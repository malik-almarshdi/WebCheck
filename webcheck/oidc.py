"""OpenID Connect single sign-on (decision D-1: configurable; the identity provider is the company's choice).

Authorization code flow with PKCE (S256), ``state`` and ``nonce``, confidential client (client_secret_basic).
The ID token is checked in full before anyone is signed in:

* signature with the provider's published key (JWKS, by ``kid``); only RS256, PS256 and ES256 are accepted —
  never ``none`` or a shared-secret algorithm, so a token cannot be forged with the client secret;
* ``iss`` equals the configured issuer, ``aud`` contains the client id (and ``azp`` is the client id when
  there are several audiences), ``exp``/``iat`` within 60 s of skew, ``nonce`` equals the one sent;
* ``email`` present with ``email_verified`` true, and its domain in ``WEBCHECK_OIDC_ALLOWED_DOMAINS`` when
  that is set.

Accounts: an identity (issuer, subject) is linked to one account. The first sign-in links to the existing
account with the same verified address; with ``WEBCHECK_OIDC_AUTO_CREATE=1`` (which requires an allowed-domain
list) an account is created, without any project access (projects are joined by invitation). If the provider
says the user signed in with a second factor (``amr`` contains ``mfa``, ``otp``, ``hwk`` or ``swk``),
WebCheck's own second-factor requirement is met for that session.
"""
from __future__ import annotations

import base64
import hashlib
import json
import logging
import secrets
import threading
import time

import requests
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

log = logging.getLogger("webcheck.oidc")

ALGORITHMS = ("RS256", "PS256", "ES256")
SKEW = 60
CACHE_SECONDS = 600
TIMEOUT = 10
MFA_AMR = {"mfa", "otp", "hwk", "swk", "fido"}


class OidcError(Exception):
    def __init__(self, message: str = "", code: str | None = None):
        super().__init__(message)
        self.code = code


def _b64(data: str) -> bytes:
    return base64.urlsafe_b64decode(data + "=" * (-len(data) % 4))


def _int(data: str) -> int:
    return int.from_bytes(_b64(data), "big")


def pkce_pair() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
    return verifier, challenge


def verify_signature(jwk: dict, alg: str, signing_input: bytes, signature: bytes) -> None:
    if alg in ("RS256", "PS256"):
        if jwk.get("kty") != "RSA":
            raise OidcError("key type does not match the algorithm")
        key = rsa.RSAPublicNumbers(_int(jwk["e"]), _int(jwk["n"])).public_key()
        pad = padding.PKCS1v15() if alg == "RS256" else padding.PSS(padding.MGF1(hashes.SHA256()), 32)
        key.verify(signature, signing_input, pad, hashes.SHA256())
    elif alg == "ES256":
        if jwk.get("kty") != "EC" or jwk.get("crv") != "P-256" or len(signature) != 64:
            raise OidcError("key type does not match the algorithm")
        key = ec.EllipticCurvePublicNumbers(_int(jwk["x"]), _int(jwk["y"]), ec.SECP256R1()).public_key()
        r, s = int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big")
        key.verify(encode_dss_signature(r, s), signing_input, ec.ECDSA(hashes.SHA256()))
    else:
        raise OidcError(f"algorithm {alg!r} is not accepted")


def validate_id_token(token: str, jwks: dict, issuer: str, client_id: str, nonce: str,
                      now: float | None = None) -> dict:
    """The verified claims of ``token`` (raises OidcError on any failure)."""
    try:
        head_b64, body_b64, sig_b64 = token.split(".")
        header, claims, signature = json.loads(_b64(head_b64)), json.loads(_b64(body_b64)), _b64(sig_b64)
    except (ValueError, json.JSONDecodeError) as exc:
        raise OidcError("the ID token is malformed") from exc
    alg = header.get("alg")
    if alg not in ALGORITHMS:
        raise OidcError(f"algorithm {alg!r} is not accepted")
    keys = [k for k in (jwks.get("keys") or []) if isinstance(k, dict)
            and (header.get("kid") is None or k.get("kid") == header.get("kid"))
            and k.get("use", "sig") == "sig"]
    if not keys:
        raise OidcError("no published key matches the token")
    for k in keys:
        try:
            verify_signature(k, alg, f"{head_b64}.{body_b64}".encode(), signature)
            break
        except Exception:                                      # noqa: BLE001 - try the next key
            continue
    else:
        raise OidcError("the ID token's signature is not valid")
    now = time.time() if now is None else now
    if claims.get("iss") != issuer:
        raise OidcError("the ID token is from another issuer")
    aud = claims.get("aud")
    auds = aud if isinstance(aud, list) else [aud]
    if client_id not in auds or (len(auds) > 1 and claims.get("azp") != client_id):
        raise OidcError("the ID token is for another client")
    try:
        if float(claims["exp"]) < now - SKEW or float(claims.get("iat", now)) > now + SKEW:
            raise OidcError("the ID token has expired")
    except (KeyError, TypeError, ValueError):
        raise OidcError("the ID token has no valid expiry") from None
    if not nonce or not secrets.compare_digest(str(claims.get("nonce", "")), nonce):
        raise OidcError("the ID token's nonce does not match")
    if not claims.get("sub"):
        raise OidcError("the ID token has no subject")
    return claims


class OidcClient:
    def __init__(self, settings, http=None):
        self.settings = settings
        self.http = http or requests.Session()
        self._lock = threading.Lock()
        self._discovery: tuple[float, dict] | None = None
        self._jwks: tuple[float, dict] | None = None

    @property
    def redirect_uri(self) -> str:
        return f"{self.settings.public_url}/auth/oidc/callback"

    def _get(self, url: str) -> dict:
        r = self.http.get(url, timeout=TIMEOUT, allow_redirects=False)
        if r.status_code != 200:
            raise OidcError(f"the identity provider answered {r.status_code}")
        return r.json()

    def discovery(self) -> dict:
        with self._lock:
            if self._discovery and self._discovery[0] > time.time():
                return self._discovery[1]
        doc = self._get(f"{self.settings.oidc_issuer.rstrip('/')}/.well-known/openid-configuration")
        if doc.get("issuer") != self.settings.oidc_issuer:
            raise OidcError("the provider's discovery document names another issuer")
        for key in ("authorization_endpoint", "token_endpoint", "jwks_uri"):
            if not str(doc.get(key, "")).startswith(("https://", "http://127.")):
                raise OidcError(f"the provider's {key} is not an https address")
        with self._lock:
            self._discovery = (time.time() + CACHE_SECONDS, doc)
        return doc

    def jwks(self, refresh: bool = False) -> dict:
        with self._lock:
            if not refresh and self._jwks and self._jwks[0] > time.time():
                return self._jwks[1]
        keys = self._get(self.discovery()["jwks_uri"])
        with self._lock:
            self._jwks = (time.time() + CACHE_SECONDS, keys)
        return keys

    def authorization_url(self, state: str, nonce: str, challenge: str) -> str:
        from urllib.parse import urlencode
        params = {"response_type": "code", "client_id": self.settings.oidc_client_id,
                  "redirect_uri": self.redirect_uri, "scope": "openid email profile", "state": state,
                  "nonce": nonce, "code_challenge": challenge, "code_challenge_method": "S256"}
        return self.discovery()["authorization_endpoint"] + "?" + urlencode(params)

    def exchange(self, code: str, verifier: str, nonce: str) -> dict:
        r = self.http.post(self.discovery()["token_endpoint"], timeout=TIMEOUT, allow_redirects=False,
                           auth=(self.settings.oidc_client_id, self.settings.oidc_client_secret),
                           data={"grant_type": "authorization_code", "code": code,
                                 "redirect_uri": self.redirect_uri, "code_verifier": verifier})
        if r.status_code != 200:
            raise OidcError(f"the code exchange was refused ({r.status_code})")
        token = (r.json() or {}).get("id_token")
        if not token:
            raise OidcError("the provider returned no ID token")
        try:
            claims = validate_id_token(token, self.jwks(), self.settings.oidc_issuer,
                                       self.settings.oidc_client_id, nonce)
        except OidcError as exc:
            if "key" not in str(exc) and "signature" not in str(exc):
                raise
            claims = validate_id_token(token, self.jwks(refresh=True), self.settings.oidc_issuer,
                                       self.settings.oidc_client_id, nonce)       # the provider rotated keys
        email = str(claims.get("email") or "").strip()
        if not email or claims.get("email_verified") is not True:
            raise OidcError("the provider did not confirm a verified e-mail address")
        domain = email.rsplit("@", 1)[-1].lower()
        if self.settings.oidc_allowed_domains and domain not in self.settings.oidc_allowed_domains:
            raise OidcError("this e-mail domain may not sign in here")
        amr = claims.get("amr") if isinstance(claims.get("amr"), list) else []
        return {"issuer": claims["iss"], "subject": str(claims["sub"])[:255], "email": email,
                "mfa": bool(MFA_AMR & {str(a).lower() for a in amr})}


def link_account(db, auth, settings, identity: dict, client: str, audit=None, link_to=None):
    """The account for a verified identity: linked before, linked now by address, or created (auto-create).
    Returns (user, how) or raises OidcError.

    FR-02: an identity is linked by address only to an account whose address was proven (``email_verified_at``)
    and that has no other identity at this issuer; otherwise the person signs in with the account's password and
    links single sign-on from Account security (``link_to``: the signed-in account, which must have the same
    address)."""
    from sqlalchemy import func, select, update

    from webcheck.auth import AuthError, normalise_email
    from webcheck.models import OidcIdentity, User
    with db.session() as s:
        link = s.get(OidcIdentity, (identity["issuer"], identity["subject"]))
        if link_to is not None:
            if link is not None and link.user_id != link_to.id:
                raise OidcError("This single sign-on identity is linked to another account.", "sso_failed")
            if normalise_email(identity["email"]).lower() != link_to.email.lower():
                raise OidcError("The identity provider's address is not this account's address.", "sso_failed")
            if link is None:
                if s.scalar(select(OidcIdentity.subject).where(OidcIdentity.user_id == link_to.id,
                                                               OidcIdentity.issuer == identity["issuer"])):
                    raise OidcError("This account is already linked to another identity.", "sso_failed")
                s.add(OidcIdentity(user_id=link_to.id, issuer=identity["issuer"], subject=identity["subject"],
                                   last_login_at=func.now()))
            s.execute(update(User).where(User.id == link_to.id, User.email_verified_at.is_(None))
                      .values(email_verified_at=func.now()))
            if audit is not None:
                audit.record_now(actor_id=link_to.id, actor_email=link_to.email, action="auth.sso_link",
                                 client=client, details={"issuer": identity["issuer"]})
            return link_to, "linked_now"
        if link is not None:
            user = s.get(User, link.user_id)
            s.execute(update(OidcIdentity).where(OidcIdentity.issuer == link.issuer,
                                                 OidcIdentity.subject == link.subject)
                      .values(last_login_at=func.now()))
            how = "linked"
        else:
            user = s.scalar(select(User).where(func.lower(User.email) == normalise_email(identity["email"]).lower()))
            how = "matched"
            if user is not None:
                if user.email_verified_at is None:
                    raise OidcError("The account's address was never confirmed.", "sso_unverified")
                if s.scalar(select(OidcIdentity.subject).where(OidcIdentity.user_id == user.id,
                                                               OidcIdentity.issuer == identity["issuer"])):
                    raise OidcError("The account is linked to another identity at this provider.", "sso_failed")
    if user is None:
        if not settings.oidc_auto_create:
            raise OidcError("There is no WebCheck account for this address. Ask an administrator or a project "
                            "manager to invite you.", "sso_no_account")
        try:
            user = auth.register(identity["email"], secrets.token_urlsafe(48) + "Aa1!", client)
        except AuthError as exc:
            raise OidcError(str(exc)) from None
        how = "created"
        with db.session() as s:                          # the provider verified the address
            s.execute(update(User).where(User.id == user.id).values(email_verified_at=func.now()))
    if not user.is_active:
        raise OidcError("This account is deactivated.", "sso_failed")
    if how != "linked":
        with db.session() as s:
            s.add(OidcIdentity(user_id=user.id, issuer=identity["issuer"], subject=identity["subject"],
                               last_login_at=func.now()))
    if audit is not None:
        audit.record_now(actor_id=user.id, actor_email=user.email, action="auth.sso_login", client=client,
                         details={"issuer": identity["issuer"], "how": how, "provider_mfa": identity["mfa"]})
    return user, how
