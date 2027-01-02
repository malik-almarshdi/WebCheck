"""gunicorn access logger that redacts secret-looking path segments (one-time links in the path).

``/reset/<token>`` and ``/invitations/<token>`` carry single-use tokens; an invitation token in a log could let a
log reader create the invited account. The same redaction as the application's own request log is applied.
"""
from __future__ import annotations

from gunicorn.glogging import Logger

from log_safety import redact_path


class RedactingLogger(Logger):
    def atoms(self, resp, req, environ, request_time):
        atoms = super().atoms(resp, req, environ, request_time)
        for key in ("U", "r"):
            if key in atoms and atoms[key]:
                if key == "U":
                    atoms[key] = redact_path(atoms[key])
                else:
                    method, _, rest = atoms[key].partition(" ")
                    path, _, proto = rest.rpartition(" ")
                    atoms[key] = f"{method} {redact_path(path)} {proto}"
        return atoms
