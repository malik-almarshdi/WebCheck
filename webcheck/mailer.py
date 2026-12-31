"""Outgoing e-mail for invitations and password recovery (decision D-8: configurable, off by default).

Back ends (``WEBCHECK_MAIL_BACKEND``):

* ``none`` (default): nothing is sent. Invitation and reset links are shown once to the administrator or
  project manager who created them, to pass on by a channel they trust.
* ``smtp``: ``WEBCHECK_SMTP_HOST``/``PORT``/``USER``/``PASSWORD`` (or ``_FILE``), ``WEBCHECK_SMTP_TLS`` =
  ``starttls`` (default, port 587) or ``tls`` (465); ``none`` is refused in production. Certificates are
  verified with the system trust store.
* ``file`` (development only): each message is written to ``WEBCHECK_MAIL_DIR`` as an ``.eml`` file.

Messages carry links built from ``WEBCHECK_PUBLIC_URL`` only (never from the request's Host header, which
an attacker can choose), and never a password.
"""
from __future__ import annotations

import logging
import os
import smtplib
import ssl
import uuid
from email.message import EmailMessage
from email.utils import formatdate, make_msgid

log = logging.getLogger("webcheck.mailer")
TIMEOUT = 15


class MailError(RuntimeError):
    pass


class Mailer:
    def __init__(self, settings):
        self.settings = settings

    @property
    def enabled(self) -> bool:
        return self.settings.mail_backend != "none"

    def link(self, path: str) -> str:
        """An absolute link on WEBCHECK_PUBLIC_URL (raises if it is not configured)."""
        if not self.settings.public_url:
            raise MailError("WEBCHECK_PUBLIC_URL is not set")
        return self.settings.public_url + path

    def send(self, to: str, subject: str, body: str) -> None:
        if not self.enabled:
            raise MailError("e-mail is not configured")
        msg = EmailMessage()
        msg["From"], msg["To"], msg["Subject"] = self.settings.mail_from or "webcheck@localhost", to, subject
        msg["Date"], msg["Message-ID"] = formatdate(localtime=False), make_msgid(domain="webcheck")
        msg["Auto-Submitted"] = "auto-generated"
        msg.set_content(body)
        if self.settings.mail_backend == "file":
            os.makedirs(self.settings.mail_dir, mode=0o700, exist_ok=True)
            path = os.path.join(self.settings.mail_dir, f"{uuid.uuid4().hex}.eml")
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(bytes(msg))
            return
        s = self.settings
        try:
            if s.smtp_tls == "tls":
                conn = smtplib.SMTP_SSL(s.smtp_host, s.smtp_port, timeout=TIMEOUT,
                                        context=ssl.create_default_context())
            else:
                conn = smtplib.SMTP(s.smtp_host, s.smtp_port, timeout=TIMEOUT)
                if s.smtp_tls == "starttls":
                    conn.starttls(context=ssl.create_default_context())
            with conn:
                if s.smtp_user:
                    conn.login(s.smtp_user, s.smtp_password or "")
                conn.send_message(msg)
        except (OSError, smtplib.SMTPException) as exc:
            log.warning("mail not sent", extra={"event": "mail_failed", "error": exc.__class__.__name__})
            raise MailError(f"the message could not be sent ({exc.__class__.__name__})") from None
        log.info("mail sent", extra={"event": "mail_sent"})
