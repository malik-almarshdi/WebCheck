"""Recognise hosting-platform and bot-protection responses.

Some 5xx/4xx responses are not produced by the website itself but by the
platform in front of it. Recognising them lets WebCheck give an accurate
diagnosis ("the site is waking up" instead of "the site is broken") and decide
whether retrying makes sense. WebCheck never tries to get around any of these
mechanisms: a bot-protection challenge is reported, not solved.

Signals used (all are documented or widely observed response headers):

* Render free tier (``x-render-routing`` header)
    - ``hibernate-pending-wake`` (and other ``hibernate*`` values): the service
      was asleep after 15 idle minutes and is being started. Render answers
      browser-like requests at once with a 503 "Application loading" page.
      Temporary – usually ready within about a minute.
    - ``hibernate-wake-error``: start-up failed or is still in progress.
      Temporary, but may repeat if the app keeps crashing.
    - ``suspend`` / ``suspend-by-user``: the service is suspended. Persistent.
    - ``no-deploy``: there is no live deploy. Persistent.
* Cloudflare challenge: ``cf-mitigated: challenge`` header, or a Cloudflare
  403/503/429 whose body is a challenge page.
* Other common bot-protection services (Sucuri, Imperva/Incapsula, DataDome,
  DDoS-Guard, Akamai) via their characteristic headers on 403/429/503.
"""
from __future__ import annotations

RENDER_WAKING = "render_waking"
RENDER_WAKE_ERROR = "render_wake_error"
RENDER_SUSPENDED = "render_suspended"
RENDER_NO_DEPLOY = "render_no_deploy"
BOT_CHALLENGE = "bot_challenge"

TRANSIENT_STATUSES = (502, 503, 504)

_CHALLENGE_BODY_MARKERS = (
    "/cdn-cgi/challenge-platform/",
    "cf-chl-",
    "<title>just a moment...</title>",
    "attention required! | cloudflare",
    "checking your browser before accessing",
)


def _lower_headers(headers: dict | None) -> dict:
    return {str(k).lower(): str(v) for k, v in (headers or {}).items()}


def detect_signal(status: int | None, headers: dict | None, body: bytes | str | None = b"") -> dict | None:
    """Return a dict describing a platform/bot-protection response, or None.

    Keys: kind, provider, transient (bool), label, detail, evidence.
    """
    h = _lower_headers(headers)
    if isinstance(body, bytes):
        text = body[:65536].decode("utf-8", errors="ignore").lower()
    else:
        text = (body or "")[:65536].lower()

    routing = h.get("x-render-routing", "").strip().lower()
    if routing:
        ev = f"x-render-routing: {routing}"
        if routing.startswith("suspend"):
            return {"kind": RENDER_SUSPENDED, "provider": "Render", "transient": False,
                    "label": "Service suspended by the hosting provider",
                    "detail": "Render reports that this service is suspended (by its owner or by Render). "
                              "It will not come back on its own.", "evidence": ev}
        if routing == "no-deploy":
            return {"kind": RENDER_NO_DEPLOY, "provider": "Render", "transient": False,
                    "label": "No live deployment",
                    "detail": "Render reports that this service has no live deploy.", "evidence": ev}
        if routing == "hibernate-wake-error":
            return {"kind": RENDER_WAKE_ERROR, "provider": "Render", "transient": True,
                    "label": "Service failed to wake up (yet)",
                    "detail": "Render tried to start the sleeping service but it is not ready – it may still be "
                              "booting or it may be crashing on start-up.", "evidence": ev}
        if routing.startswith("hibernate"):
            return {"kind": RENDER_WAKING, "provider": "Render", "transient": True,
                    "label": "Website is waking up (hosting cold start)",
                    "detail": "The site runs on Render's free tier, which puts it to sleep after 15 idle minutes. "
                              "Render answers with a temporary 503 'Application loading' page while it starts "
                              "the app (about a minute).", "evidence": ev}

    if status in (403, 429, 503):
        server = h.get("server", "").lower()
        if h.get("cf-mitigated", "").lower() == "challenge" or (
                "cloudflare" in server and any(m in text for m in _CHALLENGE_BODY_MARKERS)):
            return {"kind": BOT_CHALLENGE, "provider": "Cloudflare", "transient": False,
                    "label": "Blocked by bot protection (Cloudflare challenge)",
                    "detail": "Cloudflare answered with a browser challenge instead of the page. WebCheck does not "
                              "solve or bypass challenges.",
                    "evidence": f"HTTP {status}" + (", cf-mitigated: challenge" if "cf-mitigated" in h else
                                                     ", Cloudflare challenge page")}
        others = (
            ("x-sucuri-id", "Sucuri"), ("x-iinfo", "Imperva"), ("x-datadome", "DataDome"),
            ("x-dd-b", "DataDome"),
        )
        for header, provider in others:
            if header in h and status in (403, 429):
                return {"kind": BOT_CHALLENGE, "provider": provider, "transient": False,
                        "label": f"Blocked by bot protection ({provider})",
                        "detail": f"{provider} blocked the automated request. WebCheck does not bypass bot "
                                  "protection.", "evidence": f"HTTP {status}, {header} header"}
        if "ddos-guard" in server and status in (403, 429):
            return {"kind": BOT_CHALLENGE, "provider": "DDoS-Guard", "transient": False,
                    "label": "Blocked by bot protection (DDoS-Guard)",
                    "detail": "DDoS-Guard blocked the automated request. WebCheck does not bypass bot protection.",
                    "evidence": f"HTTP {status}, server: {server}"}
        if "akamaighost" in server and status == 403 and "access denied" in text:
            return {"kind": BOT_CHALLENGE, "provider": "Akamai", "transient": False,
                    "label": "Blocked by bot protection (Akamai)",
                    "detail": "Akamai denied the automated request. WebCheck does not bypass bot protection.",
                    "evidence": f"HTTP {status}, server: {server}"}
    return None


def is_retryable(status: int | None, signal: dict | None) -> bool:
    """Retry only transient gateway errors that are not known to be persistent."""
    if signal is not None:
        return bool(signal.get("transient"))
    return status in TRANSIENT_STATUSES


def parse_retry_after(value: str | None, cap: float) -> float | None:
    """Seconds from a Retry-After header (delta-seconds form only), capped."""
    if not value:
        return None
    try:
        secs = float(value.strip())
    except ValueError:
        return None
    if secs < 0:
        return None
    return min(secs, cap)
