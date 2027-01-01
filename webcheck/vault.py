"""Credential vault (Phase 4): sealed by the web app, opened only by the scan workers.

Key management (decision D-3, documented in docs/SECURITY.md):

* **Asymmetric envelope.** Each credential is sealed to the vault's *public* key: a fresh X25519 key pair
  per seal, ECDH with the vault key, HKDF-SHA256, AES-256-GCM. The web app holds only public keys, so a
  compromised web process can store credentials but cannot read any. Only the scan workers hold the
  private keys, and open a credential at the moment a run needs it.
* **Bound to its row.** The AES-GCM associated data is the credential's id, project, kind, key id and
  version: a ciphertext copied to another row or project, or replayed after a rotation, does not open.
* **Keys outside the database.** Key files live in ``WEBCHECK_VAULT_KEY_DIR``: ``<key_id>.pub`` (web and
  workers) and ``<key_id>.key`` (workers only; refused unless only the owner can read it). Never in the
  database, never in an environment variable. ``python -m webcheck vault-keygen`` creates a pair; keys
  made with ``--dev`` are refused in production.
* **Rotation.** A new key pair becomes current (the newest key id, or ``WEBCHECK_VAULT_CURRENT_KEY``);
  ``python -m webcheck vault-rekey`` (worker side) re-seals every credential to it; the old private key
  can then be destroyed, which makes any leftover copy of old ciphertext (backups, WAL) unreadable.
* **Secrets never leave as text.** The API is write-only for secret fields; opened secrets are wrapped
  in ``Secret`` (redacted ``repr``) and registered with the log scrubber and evidence redaction for the run.
"""
from __future__ import annotations

import base64
import json
import os
import re
import secrets as pysecrets
import stat
from dataclasses import dataclass

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

INFO = b"webcheck-vault-v1"
KEY_ID = re.compile(r"^[a-z0-9][a-z0-9-]{2,31}$")
MAX_SECRET_BYTES = 16 * 1024

# credential kinds and the fields each holds (secret fields are sealed; nothing is stored in the clear)
# Every credential is bound to one origin (scheme, host, port), sealed with its secret (security review SEC-01):
# a project admin who moves a website to another host, or attaches the credential to a new website, cannot make a
# worker send it there, and re-binding needs the secret itself (a rotation).
KINDS = {
    "form_login": {"required": ("origin", "username", "password"),
                   "optional": ("login_url", "username_selector", "password_selector", "submit_selector",
                                "success_selector")},
    "http_basic": {"required": ("origin", "username", "password"), "optional": ()},
    "bearer_token": {"required": ("origin", "token",), "optional": ()},
    "header": {"required": ("origin", "name", "value"), "optional": ()},
    "cookie": {"required": ("origin", "name", "value"), "optional": ("domain", "path")},
}
SECRET_FIELDS = {"password", "token", "value"}       # always treated as secret (also usernames, for redaction)


class VaultError(ValueError):
    pass


class VaultUnavailable(RuntimeError):
    pass


class Secret(str):
    """A string that never prints itself."""

    def __repr__(self) -> str:
        return "Secret('***')"

    __str__ = str.__str__


def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


def aad(credential_id, project_id, kind: str, key_id: str, version: int) -> bytes:
    return f"{INFO.decode()}|{credential_id}|{project_id}|{kind}|{key_id}|{version}".encode()


def _derive(shared: bytes, eph_pub: bytes, vault_pub: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=eph_pub + vault_pub, info=INFO).derive(shared)


def _raw_pub(pub: X25519PublicKey) -> bytes:
    return pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def seal(public: X25519PublicKey, plaintext: bytes, associated: bytes) -> tuple[bytes, bytes, bytes]:
    eph = X25519PrivateKey.generate()
    eph_pub = _raw_pub(eph.public_key())
    key = _derive(eph.exchange(public), eph_pub, _raw_pub(public))
    nonce = pysecrets.token_bytes(12)
    return eph_pub, nonce, AESGCM(key).encrypt(nonce, plaintext, associated)


def unseal(private: X25519PrivateKey, eph_pub: bytes, nonce: bytes, ciphertext: bytes, associated: bytes) -> bytes:
    try:                     # any failure (bad point, tag, length) is the same answer: it does not open
        key = _derive(private.exchange(X25519PublicKey.from_public_bytes(eph_pub)), eph_pub,
                      _raw_pub(private.public_key()))
        return AESGCM(key).decrypt(nonce, ciphertext, associated)
    except Exception:
        raise VaultError("the credential could not be opened (wrong key, or the stored data was changed)") from None


# ---- key files ---------------------------------------------------------------------------------------------
@dataclass
class KeyRing:
    public: dict          # key_id -> X25519PublicKey
    private: dict         # key_id -> X25519PrivateKey (workers only)
    dev: set              # key ids created with --dev
    current: str

    def current_public(self) -> tuple[str, X25519PublicKey]:
        return self.current, self.public[self.current]


def _check_private_file(path: str) -> None:
    st = os.stat(path, follow_symlinks=False)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise VaultUnavailable(f"{path}: a private vault key must be a regular file, not a link")
    if st.st_mode & 0o077:
        raise VaultUnavailable(f"{path}: a private vault key must be readable by its owner only (chmod 600)")


def load_keys(key_dir: str | None, *, private: bool, production: bool, current: str | None = None) -> KeyRing:
    if not key_dir:
        raise VaultUnavailable("the credential vault is not configured (set WEBCHECK_VAULT_KEY_DIR)")
    if not os.path.isdir(key_dir):
        raise VaultUnavailable(f"WEBCHECK_VAULT_KEY_DIR {key_dir!r} is not a directory")
    pubs, privs, dev = {}, {}, set()
    for name in sorted(os.listdir(key_dir)):
        kid, _, ext = name.rpartition(".")
        if not KEY_ID.match(kid) or ext not in ("pub", "key"):
            continue
        path = os.path.join(key_dir, name)
        if ext == "key" and not private:
            continue                                         # the web app never opens private keys
        if ext == "key":
            _check_private_file(path)
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        if data.get("key_id") != kid:
            raise VaultUnavailable(f"{path}: the key id inside does not match the file name")
        if data.get("dev"):
            dev.add(kid)
        if ext == "pub":
            pubs[kid] = X25519PublicKey.from_public_bytes(base64.b64decode(data["public"]))
        else:
            privs[kid] = X25519PrivateKey.from_private_bytes(base64.b64decode(data["private"]))
    for kid, key in privs.items():                           # a private key's public half must match its .pub
        derived = key.public_key()
        if kid in pubs and _raw_pub(pubs[kid]) != _raw_pub(derived):
            raise VaultUnavailable(f"vault key {kid}: the private key does not match its public key")
        pubs.setdefault(kid, derived)
    if not pubs:
        raise VaultUnavailable(f"no vault keys in {key_dir!r} (create one with python -m webcheck vault-keygen)")
    if production and dev:
        raise VaultUnavailable(f"development vault keys are not allowed in production: {', '.join(sorted(dev))}")
    cur = current or sorted(pubs)[-1]
    if cur not in pubs:
        raise VaultUnavailable(f"the current vault key {cur!r} is not in {key_dir!r}")
    if private and cur not in privs:
        raise VaultUnavailable(f"the workers have no private key for the current vault key {cur!r}")
    return KeyRing(pubs, privs, dev, cur)


def generate_key(key_dir: str, key_id: str | None = None, dev: bool = False) -> str:
    """Write ``<id>.key`` (0600) and ``<id>.pub``; key ids sort by creation (date prefix)."""
    import datetime
    kid = key_id or ("dev-" if dev else "") + datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%d%H%M%S")
    if not KEY_ID.match(kid):
        raise VaultError("key ids are 3–32 lower-case letters, digits and dashes")
    os.makedirs(key_dir, mode=0o700, exist_ok=True)
    priv = X25519PrivateKey.generate()
    raw = priv.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                             serialization.NoEncryption())
    key_path, pub_path = os.path.join(key_dir, f"{kid}.key"), os.path.join(key_dir, f"{kid}.pub")
    if os.path.exists(key_path) or os.path.exists(pub_path):
        raise VaultError(f"vault key {kid} already exists")
    fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump({"key_id": kid, "private": _b64(raw), "dev": dev}, f)
    with open(pub_path, "w", encoding="utf-8") as f:
        json.dump({"key_id": kid, "public": _b64(_raw_pub(priv.public_key())), "dev": dev}, f)
    os.chmod(pub_path, 0o644)
    return kid


# ---- payloads ----------------------------------------------------------------------------------------------
def normalize_origin(value: str) -> str:
    """scheme://host[:port] in lower case, the default port dropped; a URL's path, query and fragment are ignored."""
    from urllib.parse import urlsplit

    from webcheck.browser_authorizations import origin_of_url
    try:
        p = urlsplit(str(value).strip())
        port = p.port
    except ValueError:
        raise VaultError("origin must be an http(s) URL such as https://app.example.com.") from None
    if p.scheme.lower() not in ("http", "https") or not p.hostname or p.username or p.password \
            or origin_of_url(str(value)) is None:          # review SR-06: also a backslash before the path
        raise VaultError("origin must be an http(s) URL such as https://app.example.com.")
    host = p.hostname.lower().rstrip(".")                  # review SR-07: the same form as everywhere else
    host = f"[{host}]" if ":" in host else host
    default = {"http": 80, "https": 443}[p.scheme.lower()]
    return f"{p.scheme.lower()}://{host}" + (f":{port}" if port and port != default else "")


def validate_payload(kind: str, fields: dict) -> dict:
    spec = KINDS.get(kind)
    if spec is None:
        raise VaultError(f"Kind must be one of: {', '.join(KINDS)}.")
    if not isinstance(fields, dict):
        raise VaultError("Send the credential's fields as an object.")
    allowed = set(spec["required"]) | set(spec["optional"])
    unknown = set(fields) - allowed
    if unknown:
        raise VaultError(f"Unknown field(s) for {kind}: {', '.join(sorted(unknown))}.")
    fields = dict(fields)
    if kind == "form_login" and not fields.get("origin") and isinstance(fields.get("login_url"), str):
        fields["origin"] = fields["login_url"]           # the sign-in page's origin, when that is all that is given
    out = {}
    for name in allowed:
        value = fields.get(name)
        if value is None or value == "":
            if name in spec["required"]:
                raise VaultError(f"'{name}' is required for {kind}.")
            continue
        if not isinstance(value, str) or len(value) > 4096 or "\x00" in value:
            raise VaultError(f"'{name}' must be text of at most 4096 characters.")
        out[name] = value
    if "origin" in out:
        out["origin"] = normalize_origin(out["origin"])
        if kind == "form_login" and out.get("login_url") and normalize_origin(out["login_url"]) != out["origin"]:
            raise VaultError("login_url must be on the credential's origin.")
    if kind == "header" and not re.match(r"^[A-Za-z0-9-]{1,64}$", out["name"]):
        raise VaultError("A header name may contain letters, digits and dashes only.")
    if kind == "form_login" and out.get("login_url") and not out["login_url"].lower().startswith(("http://", "https://")):
        raise VaultError("login_url must be an http(s) URL.")
    if len(json.dumps(out).encode()) > MAX_SECRET_BYTES:
        raise VaultError("The credential is too large.")
    return out


def secret_values(payload: dict) -> list[str]:
    """Every value that must never appear in logs, evidence or reports."""
    return [v for k, v in payload.items() if k in SECRET_FIELDS or k == "username" and len(v) >= 4]
