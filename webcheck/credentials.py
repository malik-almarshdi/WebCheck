"""Project credentials (Phase 4): write-only for people, opened only by workers for a run.

``CredentialService`` (web app, app role, public keys only): admins create, rename, rotate (replace the
secret) and delete credentials; testers and above see metadata (name, kind, which fields it has, key id,
version, dates), never a secret value: there is no endpoint that returns one. Every change is audited
without secret values, with the role re-checked inside the writing transaction.

``CredentialOpener`` (scan workers, worker role, private keys): opens one credential of a run's project,
records ``last_used_at``, registers its values with the log scrubber, and returns them wrapped in
``vault.Secret``. ``rekey`` (owner role, CLI) re-seals every credential under the current key.
"""
from __future__ import annotations

import json
import logging
import uuid
from datetime import datetime, timezone

from sqlalchemy import func, select, update
from sqlalchemy.exc import IntegrityError

import log_safety
from webcheck import vault
from webcheck.models import AuditEvent, Credential
from webcheck.policy import require

log = logging.getLogger("webcheck.credentials")
MAX_PER_PROJECT = 50


class CredentialError(ValueError):
    pass


def _uuid(value):
    try:
        return uuid.UUID(str(value))
    except (TypeError, ValueError):
        return None


def credential_public(c: Credential) -> dict:
    return {"id": str(c.id), "project_id": str(c.project_id), "name": c.name, "kind": c.kind,
            "fields": list(c.fields or []), "key_id": c.key_id, "version": c.version,
            "created_at": c.created_at.isoformat() if c.created_at else None,
            "rotated_at": c.rotated_at.isoformat() if c.rotated_at else None,
            "last_used_at": c.last_used_at.isoformat() if c.last_used_at else None}


def _clean_name(name) -> str:
    name = " ".join(str(name or "").split())
    if not 1 <= len(name) <= 100:
        raise CredentialError("Give the credential a name of 1 to 100 characters.")
    return name


class CredentialService:
    def __init__(self, db, projects, audit, keys: vault.KeyRing | None):
        self.db, self.projects, self.audit, self.keys = db, projects, audit, keys

    def _keys(self) -> vault.KeyRing:
        if self.keys is None:
            raise vault.VaultUnavailable("The credential vault is not configured on this server.")
        return self.keys

    def _project(self, user_id, project_id, action):
        found = self.projects.get(user_id, project_id)
        if found is None:
            raise LookupError("project not found")
        require(found[1], action)
        return found[0]

    @staticmethod
    def _seal(keys, cred_id, project_id, kind, payload, version):
        kid, pub = keys.current_public()
        eph, nonce, ct = vault.seal(pub, json.dumps(payload, sort_keys=True).encode(),
                                    vault.aad(cred_id, project_id, kind, kid, version))
        return {"key_id": kid, "version": version, "ephemeral_public": eph, "nonce": nonce, "ciphertext": ct}

    def list(self, user_id, project_id) -> list[dict]:
        project = self._project(user_id, project_id, "credential.view")
        with self.db.session() as s:
            rows = s.scalars(select(Credential).where(Credential.project_id == project.id)
                             .order_by(func.lower(Credential.name))).all()
            return [credential_public(c) for c in rows]

    def create(self, user_id, project_id, name, kind, fields) -> dict:
        project = self._project(user_id, project_id, "credential.manage")   # 404/403 before anything else
        keys = self._keys()
        name = _clean_name(name)
        try:
            payload = vault.validate_payload(kind, fields)
        except vault.VaultError as exc:
            raise CredentialError(str(exc)) from None
        cred_id = uuid.uuid4()
        sealed = self._seal(keys, cred_id, project.id, kind, payload, 1)
        try:
            with self.db.session() as s:
                self.projects._require_locked(s, project.id, user_id, "credential.manage")
                n = s.scalar(select(func.count()).select_from(Credential).where(Credential.project_id == project.id))
                if n >= MAX_PER_PROJECT:
                    raise CredentialError(f"A project can have up to {MAX_PER_PROJECT} credentials.")
                c = Credential(id=cred_id, project_id=project.id, name=name, kind=kind, fields=sorted(payload),
                               created_by=user_id, **sealed)
                s.add(c)
                s.flush()
                self.audit.record(s, actor_id=user_id, action="credential.create", project_id=project.id,
                                  target_type="credential", target_id=str(cred_id),
                                  details={"name": name, "kind": kind, "fields": sorted(payload),
                                           "key_id": sealed["key_id"]})
                out = credential_public(c)
        except IntegrityError:
            raise CredentialError("This project already has a credential with that name.") from None
        return out

    def _locked(self, s, project_id, cred_id):
        cid = _uuid(cred_id)
        c = s.scalar(select(Credential).where(Credential.id == cid, Credential.project_id == project_id)
                     .with_for_update()) if cid else None
        if c is None:
            raise LookupError("credential not found")
        return c

    def rotate(self, user_id, project_id, cred_id, fields) -> dict:
        """Replace the secret (a new version, sealed under the current key)."""
        project = self._project(user_id, project_id, "credential.manage")
        keys = self._keys()
        with self.db.session() as s:
            self.projects._require_locked(s, project.id, user_id, "credential.manage")
            c = self._locked(s, project.id, cred_id)
            try:
                payload = vault.validate_payload(c.kind, fields)
            except vault.VaultError as exc:
                raise CredentialError(str(exc)) from None
            sealed = self._seal(keys, c.id, c.project_id, c.kind, payload, c.version + 1)
            for k, v in sealed.items():
                setattr(c, k, v)
            c.fields, c.rotated_at = sorted(payload), datetime.now(timezone.utc)
            self.audit.record(s, actor_id=user_id, action="credential.rotate", project_id=project.id,
                              target_type="credential", target_id=str(c.id),
                              details={"version": c.version, "key_id": c.key_id})
            s.flush()
            return credential_public(c)

    def rename(self, user_id, project_id, cred_id, name) -> dict:
        project = self._project(user_id, project_id, "credential.manage")
        name = _clean_name(name)
        try:
            with self.db.session() as s:
                self.projects._require_locked(s, project.id, user_id, "credential.manage")
                c = self._locked(s, project.id, cred_id)
                old, c.name = c.name, name
                self.audit.record(s, actor_id=user_id, action="credential.rename", project_id=project.id,
                                  target_type="credential", target_id=str(c.id), details={"from": old, "to": name})
                s.flush()
                return credential_public(c)
        except IntegrityError:
            raise CredentialError("This project already has a credential with that name.") from None

    def delete(self, user_id, project_id, cred_id) -> None:
        """Deletes the sealed row. Copies in backups or WAL stay sealed; destroying a retired private key
        after ``vault-rekey`` makes them unreadable (docs/SECURITY.md, credential vault)."""
        project = self._project(user_id, project_id, "credential.manage")
        with self.db.session() as s:
            self.projects._require_locked(s, project.id, user_id, "credential.manage")
            c = self._locked(s, project.id, cred_id)
            s.delete(c)
            self.audit.record(s, actor_id=user_id, action="credential.delete", project_id=project.id,
                              target_type="credential", target_id=str(c.id), details={"name": c.name})


class CredentialOpener:
    """Scan workers only: open one credential for a run of its project."""

    def __init__(self, db, keys: vault.KeyRing):
        if not keys.private:
            raise vault.VaultUnavailable("this process has no private vault keys (only scan workers open credentials)")
        self.db, self.keys = db, keys

    def _audit_refused(self, cid, pid, scan_id, reason: str) -> None:
        try:
            with self.db.session() as s:
                s.add(AuditEvent(action="credential.use", outcome="failure", project_id=pid, target_type="credential",
                                 target_id=str(cid) if cid else None, client="worker",
                                 details={"scan_id": scan_id, "reason": reason}))
        except Exception:                                    # noqa: BLE001 - the refusal itself still stands
            log.exception("could not audit a refused credential use", extra={"event": "audit_write_failed"})

    def open(self, cred_id, project_id, scan_id: str | None = None) -> dict:
        """Decrypt a credential for one scan. SEC-10: every use is in the audit trail, written in the same
        transaction as ``last_used_at`` (so a use is never recorded without its audit event); a refused use is
        audited too. The audit event holds ids and the key id only, never a value."""
        cid, pid = _uuid(cred_id), _uuid(project_id)
        with self.db.session() as s:
            c = s.scalar(select(Credential).where(Credential.id == cid, Credential.project_id == pid)) if cid else None
            if c is None:
                self._audit_refused(cid, pid, scan_id, "not_found")
                raise LookupError("credential not found in this project")
            priv = self.keys.private.get(c.key_id)
            if priv is None:
                self._audit_refused(cid, pid, scan_id, "no_private_key")
                raise vault.VaultUnavailable(f"no private key for vault key {c.key_id!r} on this worker")
            raw = vault.unseal(priv, c.ephemeral_public, c.nonce, c.ciphertext,
                               vault.aad(c.id, c.project_id, c.kind, c.key_id, c.version))
            s.execute(update(Credential).where(Credential.id == c.id).values(last_used_at=func.now()))
            s.add(AuditEvent(action="credential.use", project_id=c.project_id, target_type="credential",
                             target_id=str(c.id), client="worker",
                             details={"scan_id": scan_id, "kind": c.kind, "key_id": c.key_id, "version": c.version}))
            kind = c.kind
        payload = {k: vault.Secret(v) for k, v in json.loads(raw).items()}
        for v in vault.secret_values(payload):
            log_safety.register_secret(v)
        return {"kind": kind, **payload}

    @staticmethod
    def forget(opened: dict) -> None:
        for v in vault.secret_values({k: v for k, v in opened.items() if k != "kind"}):
            log_safety.forget_secret(v)


def rekey(db, keys: vault.KeyRing) -> dict:
    """Owner role (CLI): re-seal every credential not under the current key. Returns counts."""
    kid, pub = keys.current_public()
    done = skipped = 0
    with db.session() as s:
        rows = s.scalars(select(Credential).where(Credential.key_id != kid).with_for_update()).all()
        for c in rows:
            priv = keys.private.get(c.key_id)
            if priv is None:
                skipped += 1
                continue
            raw = vault.unseal(priv, c.ephemeral_public, c.nonce, c.ciphertext,
                               vault.aad(c.id, c.project_id, c.kind, c.key_id, c.version))
            version = c.version + 1
            eph, nonce, ct = vault.seal(pub, raw, vault.aad(c.id, c.project_id, c.kind, kid, version))
            c.key_id, c.version, c.ephemeral_public, c.nonce, c.ciphertext = kid, version, eph, nonce, ct
            done += 1
    return {"resealed": done, "without_private_key": skipped, "current_key": kid}
