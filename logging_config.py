"""Structured logging for WebCheck.

``configure_logging()`` installs one handler on the ``webcheck`` logger:

* ``json`` – one JSON object per line (for log collectors), e.g.
  ``{"ts": "2026-12-26T08:00:00.123Z", "level": "INFO", "logger": "webcheck.jobs",
  "msg": "scan finished", "event": "scan_finished", "scan_id": "…", "duration_s": 12.3}``
* ``text`` – human-readable ``ts LEVEL logger msg key=value …`` (development).

Extra fields are passed with ``log.info("…", extra={"event": "…", …})``. When a
record is logged inside a Flask request, its ``request_id`` is added
automatically, so a request and the scan it queued can be correlated.

Never log secrets, cookies or full query strings. As a last line of defence,
every message, string field and traceback passes through
``log_safety.scrub_text`` (credentials, query strings, tokens and secret-looking
path segments are replaced by ``[redacted]``). The Werkzeug development
server's own request lines are scrubbed the same way.
"""
from __future__ import annotations

import json
import logging
import sys
from datetime import datetime, timezone

from log_safety import scrub_text

LOGGER_NAME = "webcheck"
_HANDLER_FLAG = "_webcheck_handler"

# attributes every LogRecord has; anything else came in through ``extra=``
_STANDARD_ATTRS = set(vars(logging.LogRecord("x", logging.INFO, "x", 0, "x", None, None))) | {"message", "asctime"}


class RequestContextFilter(logging.Filter):
    """Add the current Flask request id (if any) to every record."""

    def filter(self, record: logging.LogRecord) -> bool:
        if not hasattr(record, "request_id"):
            try:
                from flask import g, has_request_context
                if has_request_context():
                    rid = g.get("request_id")
                    if rid:
                        record.request_id = rid
            except Exception:  # logging must never fail because of Flask
                pass
        return True


class ScrubFilter(logging.Filter):
    """Scrub a third-party logger's fully formatted message (used for ``werkzeug``)."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            record.msg = scrub_text(record.getMessage())
            record.args = None
        except Exception:
            pass
        return True


def _safe(value):
    if isinstance(value, str):
        return scrub_text(value)
    if isinstance(value, (int, float, bool, type(None))):
        return value
    return scrub_text(str(value))


def _extras(record: logging.LogRecord) -> dict:
    return {k: _safe(v) for k, v in vars(record).items() if k not in _STANDARD_ATTRS and not k.startswith("_")}


def _ts(record: logging.LogRecord) -> str:
    return datetime.fromtimestamp(record.created, tz=timezone.utc).isoformat(timespec="milliseconds").replace(
        "+00:00", "Z")


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        data = {"ts": _ts(record), "level": record.levelname, "logger": record.name,
                "msg": scrub_text(record.getMessage())}
        data.update(_extras(record))
        if record.exc_info:
            data["exc"] = scrub_text(self.formatException(record.exc_info))
        return json.dumps(data, ensure_ascii=False)


class TextFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        extras = " ".join(f"{k}={v}" for k, v in _extras(record).items())
        line = f"{_ts(record)} {record.levelname:<7} {record.name} {scrub_text(record.getMessage())}"
        if extras:
            line += f" {extras}"
        if record.exc_info:
            line += "\n" + scrub_text(self.formatException(record.exc_info))
        return line


def configure_logging(level: str = "INFO", fmt: str = "text", stream=None) -> logging.Logger:
    """Install (or replace) the WebCheck handler. Safe to call more than once."""
    logger = logging.getLogger(LOGGER_NAME)
    for h in list(logger.handlers):
        if getattr(h, _HANDLER_FLAG, False):
            logger.removeHandler(h)
    handler = logging.StreamHandler(stream or sys.stderr)
    setattr(handler, _HANDLER_FLAG, True)
    handler.setFormatter(JsonFormatter() if fmt == "json" else TextFormatter())
    handler.addFilter(RequestContextFilter())
    logger.addHandler(handler)
    logger.setLevel(getattr(logging, level.upper(), logging.INFO))
    logger.propagate = False
    wz = logging.getLogger("werkzeug")      # development server request lines include query strings
    if not any(isinstance(f, ScrubFilter) for f in wz.filters):
        wz.addFilter(ScrubFilter())
    return logger
