"""Scan orchestration: runs every checker in order and assembles the result.

This module is framework-independent; the Flask app calls :func:`run_scan`
from a background thread and reads progress through the ``progress`` callback.
"""
from __future__ import annotations

import time
from dataclasses import dataclass
from datetime import datetime, timezone

from .crawler import crawl_site, normalize_url
from .findings import FAILED, INFO, LOW, PASSED, SEVERITY_ORDER, WARNING, CheckResult, Finding
from .http_client import RateLimiter, SafeHttpClient
from .image_checker import check_images
from .link_checker import check_links
from .security_checker import check_security_headers
from .seo_checker import check_alt_text, check_js_rendering, check_meta_descriptions, check_titles
from .url_safety import normalize_input_url, validate_url
from .website_checker import check_availability

SKIPPED = "skipped"

LIMITS = {
    "max_pages": (1, 50, 20),    # (min, max, default)
    "max_depth": (0, 5, 3),
    "max_links": (1, 500, 300),
    "max_images": (1, 500, 300),
}


@dataclass
class ScanOptions:
    max_pages: int = 20
    max_depth: int = 3
    max_links: int = 300
    max_images: int = 300
    check_external_images: bool = False
    request_interval: float = 0.2   # seconds between requests (rate limit)
    max_duration: float = 300.0     # hard limit for one scan, seconds
    # Phase 5+: extended checks, from the website's test profile (webcheck/test_profiles.py)
    project_id: str | None = None
    browser: bool = False            # isolated browser checks (gated by WEBCHECK_BROWSER_TESTING)
    credential_id: str | None = None  # vault credential to sign in with (opened by the worker only)
    login_url: str | None = None
    api_spec_url: str | None = None  # OpenAPI 3 JSON document to test against
    restricted_paths: tuple = ()     # paths this credential must NOT reach (access control)
    allow_unsafe_api: bool = False   # POST/PUT/PATCH/DELETE allowed (admin-authorised, audited)
    rate_limit_probe: bool = False   # opt-in: failed sign-ins with a made-up user to see whether they are limited
    standard_account: bool = False   # the credential is an ordinary user's: another user's object is a High IDOR
    security_probes: bool = False    # extended HTTP security checks + safe probes (test profiles turn it on)
    site_url: str | None = None      # the registered website: the only origin credentials are used on
    api_examples: tuple = ()         # (name, value) pairs for API path/query parameters (e.g. real ids)
    website_id: str | None = None    # set by the worker from the scan row (never from input): the browser
                                     # authorisation is looked up for this website when the run starts
    probes_withheld: str | None = None  # set by the worker (never from input): why intrusive probes do not run
                                        # (WEBCHECK_BROWSER_TESTING=authorized without the owner's separate
                                        # authorisation, review NR-01); the probe checks are then reported skipped

    @classmethod
    def from_dict(cls, data: dict | None, *, extended: bool = False) -> "ScanOptions":
        """Bounded options from untrusted input. ``extended`` (browser, credential, API, probes) is only ever
        True for a website's saved test profile (webcheck/test_profiles.py): request bodies and stored scan
        rows never carry them (review P5R-01: they named another project's credential)."""
        data = data or {}
        values = {}
        for key, (lo, hi, default) in LIMITS.items():
            try:
                v = int(data.get(key, default))
            except (TypeError, ValueError):
                v = default
            values[key] = max(lo, min(hi, v))
        values["check_external_images"] = data.get("check_external_images") is True
        if not extended:
            return cls(**values)
        for key in ("project_id", "credential_id", "login_url", "api_spec_url", "site_url"):
            v = data.get(key)
            values[key] = v if isinstance(v, str) and 0 < len(v) <= 2048 else None
        for key in ("browser", "allow_unsafe_api", "rate_limit_probe", "standard_account"):
            values[key] = data.get(key) is True
        values["security_probes"] = data.get("security_probes") is True
        ex = data.get("api_examples")
        values["api_examples"] = tuple((k, v) for k, v in (ex.items() if isinstance(ex, dict) else ())
                                       if isinstance(k, str) and isinstance(v, str) and len(k) <= 64
                                       and len(v) <= 200)[:20]
        paths = data.get("restricted_paths")
        values["restricted_paths"] = tuple(p for p in (paths if isinstance(paths, (list, tuple)) else [])
                                           if isinstance(p, str) and p.startswith("/") and len(p) <= 300)[:20]
        return cls(**values)


class StopSignal:
    """Combines a user cancel event with the scan's time limit.

    Checkers only call ``is_set()``, so they stop for either reason.
    """

    def __init__(self, cancel_event=None, max_duration: float | None = None):
        self.cancel_event = cancel_event
        self.deadline = time.monotonic() + max_duration if max_duration else None

    @property
    def cancelled(self) -> bool:
        return bool(self.cancel_event is not None and self.cancel_event.is_set())

    @property
    def timed_out(self) -> bool:
        return self.deadline is not None and time.monotonic() >= self.deadline

    def is_set(self) -> bool:
        return self.cancelled or self.timed_out


def prepare_url(raw: str) -> str:
    """Normalise and validate user input. Raises UnsafeURLError on bad input."""
    url = normalize_input_url(raw)
    safe = validate_url(url)
    return safe.url


def _skipped(check_id: str, name: str, category: str) -> CheckResult:
    return CheckResult(check_id, name, category, status=SKIPPED, summary="Not run — site unavailable")


def run_scan(url: str, options: ScanOptions | None = None, progress=None, cancel_event=None,
             client: SafeHttpClient | None = None) -> dict:
    """Run a full scan of ``url`` (already validated by :func:`prepare_url`)."""
    options = options or ScanOptions()
    own_client = client is None
    if own_client:
        client = SafeHttpClient(rate_limiter=RateLimiter(options.request_interval))
    try:
        return _run_scan(url, options, progress, cancel_event, client)
    finally:
        if own_client:
            client.close()   # release pooled connections (W9); a caller-supplied client stays theirs


def _run_scan(url: str, options: ScanOptions, progress, cancel_event, client: SafeHttpClient) -> dict:
    stop = StopSignal(cancel_event, options.max_duration)
    started_at = datetime.now(timezone.utc)
    t0 = time.perf_counter()

    def report(stage: str, pct: float, message: str = "", **extra):
        if progress:
            progress(stage=stage, percent=round(pct, 1), message=message, **extra)

    checks: list[CheckResult] = []
    pages = []
    link_stats = {"checked": 0, "broken": 0}
    image_stats = {"checked": 0, "broken": 0}

    report("availability", 3, f"Connecting to {url}")
    first, avail_checks, avail_info = check_availability(
        client, url, progress=lambda msg: report("availability", 5, msg), stop=stop)
    checks.extend(avail_checks)
    site_up = avail_info["state"] == "available"

    if not site_up:
        checks += [
            _skipped("broken_links", "Broken internal links", "Links"),
            _skipped("broken_images", "Broken images", "Images"),
            _skipped("page_title", "Page titles", "SEO"),
            _skipped("meta_description", "Meta descriptions", "SEO"),
            _skipped("alt_text", "Image alt text", "Accessibility"),
        ]
        # Security headers are NOT judged here: when the site is unavailable, the
        # response usually comes from the hosting platform or a protection layer
        # (error/loading/challenge page), not from the website itself.
        checks.append(_skipped("security_headers", "Security headers", "Security"))
    else:
        # ---- Crawl ------------------------------------------------------------
        crawl_start = normalize_url(first.final_url) or first.final_url

        def crawl_progress(n, page_url):
            report("crawling", 8 + 47 * min(1.0, n / options.max_pages),
                   f"Crawled {n} page(s): {page_url}", pages_scanned=n)

        report("crawling", 8, "Discovering pages")
        crawl = crawl_site(client, crawl_start, options.max_pages, options.max_depth,
                           progress=crawl_progress, cancel_event=stop, first_fetch=first)
        pages = crawl.pages

        # ---- Links ------------------------------------------------------------
        def link_progress(done, total):
            frac = done / total if total else 1
            report("links", 55 + 20 * frac, f"Checked {done} of {total} internal links", links_checked=done)

        report("links", 55, "Checking internal links")
        link_check, link_stats = check_links(client, crawl, options.max_links, link_progress, stop)
        checks.append(link_check)

        # ---- Images -----------------------------------------------------------
        def image_progress(done, total):
            frac = done / total if total else 1
            report("images", 75 + 17 * frac, f"Checked {done} of {total} images", images_checked=done)

        report("images", 75, "Checking images")
        image_check, image_stats = check_images(client, crawl, options.max_images, image_progress, stop,
                                               include_external=options.check_external_images)
        checks.append(image_check)

        # ---- On-page + headers --------------------------------------------------
        report("analysis", 93, "Analysing titles, meta descriptions, alt text and headers")
        checks.append(check_titles(crawl))
        checks.append(check_meta_descriptions(crawl))
        alt_check, _ = check_alt_text(crawl)
        checks.append(alt_check)
        checks.append(check_js_rendering(crawl))
        checks += check_security_headers(first.final_url, first.headers)
        if options.security_probes and not stop.is_set():
            from .security_extra import run_security_checks
            report("analysis", 96, "Running safe security probes")
            from urllib.parse import urlsplit as _split
            linked = [u for u in crawl.link_sources if _split(u).query]     # links with parameters, crawled or not
            checks += run_security_checks(client, first.final_url, first, [p.url for p in pages] + linked,
                                          probes=options.probes_withheld is None)
            if options.probes_withheld is not None:
                from .catalogue import describe
                for cid in ("cors", "error_handling", "exposed_files", "open_redirect", "xss_indicators",
                            "sqli_indicators", "sqli_boolean"):
                    d = describe(cid)
                    checks.append(CheckResult(cid, d["name"], d["category"], "skipped", options.probes_withheld, []))
            slow = [p for p in pages if (p.elapsed_ms or 0) >= 3000]
            checks.append(CheckResult("page_speed", "Slow pages", "Performance", "passed" if not slow else "warning",
                                      f"{len(pages)} page(s) timed", [Finding(
                                          "page_speed", "Slow page", "Performance", LOW, p.final_url,
                                          f"The page took {p.elapsed_ms / 1000:.1f} s to answer.",
                                          "Profile the page (database queries, external calls) and cache what you can.",
                                          evidence=f"{p.elapsed_ms:.0f} ms") for p in slow], tested=len(pages)))

        if not first.is_html:
            avail_checks[0].findings.append(Finding(
                "availability", "Start URL is not an HTML page", "Availability", INFO, first.final_url,
                f"The start URL returned '{(first.content_type or 'unknown').split(';')[0]}' rather than HTML, "
                "so there were no pages to crawl or analyse.",
                "Scan the site's home page (or another HTML page) instead.",
                locations=[{"page": first.final_url, "where": f"Content-Type: {first.content_type or 'missing'}"}],
            ))
        if crawl.limit_reached:
            avail_checks[0].findings.append(Finding(
                "availability", "Page limit reached", "Availability", INFO, crawl.start_url,
                f"The crawl stopped after {options.max_pages} pages. Some pages were not analysed.",
                "Increase the page limit or scan specific sections separately.",
            ))

    cancelled = stop.cancelled
    timed_out = stop.timed_out and not cancelled
    if timed_out:
        checks[0].findings.append(Finding(
            "availability", "Scan time limit reached", "Availability", INFO, url,
            f"The scan stopped after the {int(options.max_duration)}-second limit; results are partial.",
            "Lower the page limit or scan a smaller section of the site.",
        ))
    findings = [f for c in checks for f in c.findings]
    findings.sort(key=lambda f: (SEVERITY_ORDER.index(f.severity), f.category, f.url))
    severity_counts = {s: 0 for s in SEVERITY_ORDER}
    for f in findings:
        severity_counts[f.severity] += 1

    counted = [c for c in checks if c.final_status() != SKIPPED]
    finished_at = datetime.now(timezone.utc)
    result = {
        "target_url": url,
        "final_url": first.final_url,
        "started_at": started_at.isoformat(),
        "finished_at": finished_at.isoformat(),
        "duration_s": round(time.perf_counter() - t0, 2),
        "cancelled": cancelled,
        "timed_out": timed_out,
        "site_reachable": first.error is None,
        "site_up": site_up,
        "availability": {
            **avail_info,
            "status_code": first.status_code,
            "response_time_ms": first.elapsed_ms,
            "error": first.error,
            "redirects": first.redirects,
            "server": (first.headers or {}).get("Server"),
        },
        "options": options.__dict__,
        "summary": {
            "pages_scanned": len(pages),
            "links_checked": link_stats.get("checked", 0),
            "broken_links": link_stats.get("broken", 0),
            "images_checked": image_stats.get("checked", 0),
            "broken_images": image_stats.get("broken", 0),
            "total_issues": sum(v for k, v in severity_counts.items() if k != INFO),
            "informational": severity_counts[INFO],
            "passed_checks": sum(1 for c in counted if c.final_status() == PASSED),
            "failed_checks": sum(1 for c in counted if c.final_status() == FAILED),
            "warning_checks": sum(1 for c in counted if c.final_status() == WARNING),
            "skipped_checks": sum(1 for c in checks if c.final_status() == SKIPPED),
            "requests_made": client.request_count,
            "severity_counts": severity_counts,
        },
        "checks": [c.to_dict() for c in checks],
        "pages": [p.to_dict() for p in pages],
        "findings": [f.to_dict() for f in findings],
    }
    report("done", 100, "Scan complete")
    return result
