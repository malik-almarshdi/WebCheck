"""Broken image detection for images hosted on the scanned site."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed

from .crawler import CrawlResult
from .findings import INFO, LOW, MEDIUM, CheckResult, Finding, status_from_findings
from .http_client import FetchResult, SafeHttpClient


def _guarded_check(client: SafeHttpClient, url: str, stop):
    """Skip work that is still queued once the scan was cancelled or timed out."""
    if stop is not None and stop.is_set():
        return None
    return client.check(url, stop=stop)

DEFAULT_MAX_IMAGES = 300
WORKERS = 4
ACCEPTABLE_NON_IMAGE_TYPES = ("application/octet-stream", "binary/octet-stream")


def classify_image_result(res: FetchResult) -> tuple[str, str, str] | None:
    if res.error:
        if res.error_kind == "blocked":
            return LOW, "Image redirects to blocked destination", f"The image URL redirects somewhere WebCheck may not contact: {res.error}"
        return MEDIUM, "Broken image", f"The image could not be loaded: {res.error}"
    code = res.status_code or 0
    if code == 429:
        return INFO, "Image not verified (rate limited)", (
            "The server answered HTTP 429 (too many requests), so this image could not be verified.")
    if code >= 400:
        return MEDIUM, "Broken image", f"The image request returned HTTP {code}, so it will not display."
    ctype = (res.content_type or "").split(";")[0].strip().lower()
    if ctype and not ctype.startswith("image/") and ctype not in ACCEPTABLE_NON_IMAGE_TYPES:
        return MEDIUM, "Image URL does not return an image", (
            f"The image URL responded with content type '{ctype}' instead of an image "
            "(often a 'soft 404' error page)."
        )
    return None


def check_images(client: SafeHttpClient, crawl: CrawlResult, max_images: int = DEFAULT_MAX_IMAGES,
                 progress=None, cancel_event=None, include_external: bool = False) -> tuple[CheckResult, dict]:
    """Check image URLs found on crawled pages.

    By default only images on the scanned site are requested. With
    ``include_external`` images on other hosts (e.g. CDNs) get a single
    HEAD/GET each as well; those hosts are never crawled. Every request still
    goes through the same SSRF validation and DNS pinning.
    """
    check = CheckResult("broken_images", "Broken images", "Images")
    images = list(crawl.image_sources.keys())
    if include_external:
        images += [u for u in sorted(crawl.external_images) if u not in crawl.image_sources]
    skipped = max(0, len(images) - max_images)
    images = images[:max_images]
    total = len(images)
    results: dict[str, FetchResult] = {}
    done = 0
    if progress:
        progress(0, total)

    with ThreadPoolExecutor(max_workers=WORKERS) as pool:
        futures = {}
        for img in images:
            if cancel_event is not None and cancel_event.is_set():
                break
            futures[pool.submit(_guarded_check, client, img, cancel_event)] = img
        for fut in as_completed(futures):
            img = futures[fut]
            try:
                res = fut.result()
                if res is None:
                    continue
                results[img] = res
            except Exception as exc:
                results[img] = FetchResult(img, img, error=str(exc), error_kind="other")
            done += 1
            if progress:
                progress(done, total)

    broken = 0
    for img in images:
        res = results.get(img)
        if res is None:
            continue
        verdict = classify_image_result(res)
        if verdict is None:
            continue
        severity, issue, desc = verdict
        if res.status_code != 429:
            broken += 1
        sources = crawl.image_sources.get(img, []) or crawl.external_image_sources.get(img, [])
        check.findings.append(Finding(
            "broken_images", issue, "Images", severity, img,
            desc + (f" Used on {len(sources)} page(s)." if sources else ""),
            "Upload the missing file, correct the image path, or remove the <img> tag from the page.",
            source_page=sources[0] if sources else None,
            evidence=(f"HTTP {res.status_code}" if res.status_code else res.error_kind)
                     + (f" after {len(res.attempts)} attempts" if res.attempts else ""),
            locations=crawl.image_locations.get(img) or [{"page": p} for p in sources],
        ))

    # Images with an empty src are broken by definition.
    for page in crawl.pages:
        empty = [i for i in page.images if not i.src]
        if empty:
            broken += len(empty)
            check.findings.append(Finding(
                "broken_images", "Image with empty src", "Images", LOW, page.final_url,
                f"{len(empty)} <img> tag(s) on this page have no src attribute, so nothing can be displayed.",
                "Add a valid src to each image or remove the empty <img> tags.",
                source_page=page.final_url,
                locations=[{"page": page.final_url, "line": i.line, "snippet": i.snippet} for i in empty],
            ))

    if skipped:
        check.findings.append(Finding(
            "broken_images", "Image check limit reached", "Images", INFO, crawl.start_url,
            f"{skipped} additional image(s) were not checked because of the per-scan limit of {max_images}.",
            "Run a focused scan on a sub-section of the site to check the remaining images.",
        ))
    if crawl.external_images and not include_external:
        check.findings.append(Finding(
            "broken_images", "External images not checked", "Images", INFO, crawl.start_url,
            f"{len(crawl.external_images)} image(s) hosted on other domains (e.g. CDNs) were not checked.",
            "Enable \"Also check external images\" in the scan options to verify them.",
            locations=[{"page": (crawl.external_image_sources.get(u) or [u])[0], "where": f"external image {u}"}
                       for u in sorted(crawl.external_images)[:10]],
        ))

    check.status = status_from_findings(check.findings)
    checked = len(results)
    check.summary = f"{checked} checked, {broken} broken"
    check.tested = checked
    return check, {"checked": checked, "broken": broken}
