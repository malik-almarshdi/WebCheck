"""Broken internal link detection (external domains are intentionally skipped in this version)."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed

from .crawler import CrawlResult
from .findings import HIGH, INFO, LOW, MEDIUM, CheckResult, Finding, status_from_findings
from .http_client import FetchResult, SafeHttpClient


def _guarded_check(client: SafeHttpClient, url: str, stop):
    """Skip work that is still queued once the scan was cancelled or timed out."""
    if stop is not None and stop.is_set():
        return None
    return client.check(url, stop=stop)

DEFAULT_MAX_LINKS = 300
WORKERS = 4


def classify_link_result(res: FetchResult) -> tuple[str, str, str] | None:
    """Return (severity, issue_type, description) when the link is broken, else None."""
    if res.error:
        if res.error_kind == "blocked":
            return LOW, "Link redirects to blocked destination", f"The link redirects somewhere WebCheck may not contact: {res.error}"
        if res.error_kind == "timeout":
            return MEDIUM, "Link timed out", "The linked URL did not respond before the timeout."
        return MEDIUM, "Link unreachable", f"The linked URL could not be loaded: {res.error}"
    code = res.status_code or 0
    if code == 429:
        return INFO, "Link not verified (rate limited)", (
            "The server answered HTTP 429 (too many requests), so this link could not be verified. "
            "WebCheck slowed down automatically.")
    if code >= 500:
        return HIGH, "Broken internal link (server error)", f"The linked page returned HTTP {code}."
    if code in (401, 403):
        return LOW, "Link requires authorization", f"The linked page returned HTTP {code}. This may be intentional for protected pages."
    if code >= 400:
        return MEDIUM, "Broken internal link", f"The linked page returned HTTP {code} (page not found or unavailable)."
    return None


def _solution(severity: str, code: int | None) -> str:
    if code == 429:
        return "Re-scan later, or allow-list the WebCheck user agent in your rate limiter / WAF."
    if code and code >= 500:
        return "Investigate the server error for this URL (application logs), or remove/update the link."
    if code in (401, 403):
        return "If the page should be public, fix its permissions; otherwise mark the link clearly as members-only."
    return "Update the link to the correct URL, restore the missing page, or add a 301 redirect to its replacement."


def check_links(client: SafeHttpClient, crawl: CrawlResult, max_links: int = DEFAULT_MAX_LINKS,
                progress=None, cancel_event=None) -> tuple[CheckResult, dict]:
    check = CheckResult("broken_links", "Broken internal links", "Links")
    links = list(crawl.link_sources.keys())
    skipped = max(0, len(links) - max_links)
    links = links[:max_links]

    results: dict[str, FetchResult] = {}
    to_fetch = []
    for link in links:
        if link in crawl.fetched:
            results[link] = crawl.fetched[link]
        else:
            to_fetch.append(link)

    done = len(results)
    total = len(links)
    if progress:
        progress(done, total)

    if to_fetch:
        with ThreadPoolExecutor(max_workers=WORKERS) as pool:
            futures = {}
            for link in to_fetch:
                if cancel_event is not None and cancel_event.is_set():
                    break
                futures[pool.submit(_guarded_check, client, link, cancel_event)] = link
            for fut in as_completed(futures):
                link = futures[fut]
                try:
                    res = fut.result()
                    if res is None:
                        continue
                    results[link] = res
                except Exception as exc:  # defensive: never crash the scan
                    results[link] = FetchResult(link, link, error=str(exc), error_kind="other")
                done += 1
                if progress:
                    progress(done, total)

    broken = 0
    unverified = 0
    for link in links:
        res = results.get(link)
        if res is None:
            continue
        verdict = classify_link_result(res)
        if verdict is None:
            continue
        severity, issue, desc = verdict
        if res.status_code == 429:
            unverified += 1
        else:
            broken += 1
        sources = crawl.link_sources.get(link, [])
        check.findings.append(Finding(
            "broken_links", issue, "Links", severity, link,
            desc + (f" Linked from {len(sources)} page(s)." if sources else ""),
            _solution(severity, res.status_code),
            source_page=sources[0] if sources else None,
            evidence=(f"HTTP {res.status_code}" if res.status_code else res.error_kind)
                     + (f" after {len(res.attempts)} attempts" if res.attempts else ""),
            locations=crawl.link_locations.get(link) or [{"page": p} for p in sources],
        ))

    if skipped:
        check.findings.append(Finding(
            "broken_links", "Link check limit reached", "Links", INFO, crawl.start_url,
            f"{skipped} additional internal link(s) were not checked because of the per-scan limit of {max_links}.",
            "Run a focused scan on a sub-section of the site to check the remaining links.",
        ))
    if crawl.external_links:
        check.findings.append(Finding(
            "broken_links", "External links not checked", "Links", INFO, crawl.start_url,
            f"{len(crawl.external_links)} link(s) to other domains were found but not checked (internal links only).",
            "No action required. Verify important outbound links manually.",
            locations=[{"page": u, "where": "external link (not checked)"} for u in sorted(crawl.external_links)[:10]],
        ))

    check.status = status_from_findings(check.findings)
    checked = len(results)
    check.summary = f"{checked} checked, {broken} broken" + (f", {unverified} rate-limited" if unverified else "")
    check.tested = checked
    return check, {"checked": checked, "broken": broken, "unverified": unverified, "results": results}
