"""Breadth-first, same-site crawler with page and depth limits.

The crawler only follows links on the same host (``www.`` is ignored when
comparing), never submits forms, skips non-HTML resources and keeps a visited
set so it cannot loop. It extracts everything the checkers need in one parse
so each page is downloaded once.
"""
from __future__ import annotations

import posixpath
import re
from collections import deque
from dataclasses import dataclass, field
from urllib.parse import urldefrag, urljoin, urlsplit, urlunsplit

from bs4 import BeautifulSoup

from .http_client import FetchResult, SafeHttpClient

NON_PAGE_EXTENSIONS = {
    ".jpg", ".jpeg", ".png", ".gif", ".webp", ".svg", ".ico", ".bmp", ".avif",
    ".pdf", ".zip", ".gz", ".tar", ".rar", ".7z", ".exe", ".dmg", ".msi",
    ".mp3", ".mp4", ".avi", ".mov", ".wmv", ".webm", ".ogg", ".wav",
    ".css", ".js", ".json", ".xml", ".rss", ".txt", ".csv",
    ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".woff", ".woff2", ".ttf", ".eot",
}
SKIP_SCHEMES = ("mailto:", "tel:", "javascript:", "data:", "sms:", "ftp:", "file:", "about:", "blob:")
MAX_SOURCES_PER_URL = 5
MAX_LOCATIONS_PER_URL = 10
SNIPPET_MAX = 180
_WS_RE = re.compile(r"\s+")
SPA_ROOT_IDS = {"root", "app", "__next", "__nuxt", "svelte", "react-root", "main-app", "q-app"}


def make_snippet(tag) -> str:
    """Compact one-line HTML of an element, as it appears in the page source."""
    text = _WS_RE.sub(" ", str(tag)).strip()
    return text if len(text) <= SNIPPET_MAX else text[: SNIPPET_MAX - 1] + "…"


def normalize_url(url: str) -> str | None:
    """Canonical form used for de-duplication (no fragment, lowercase host, no default port)."""
    try:
        url, _ = urldefrag(url.strip())
        parts = urlsplit(url)
    except ValueError:
        return None
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https") or not parts.hostname:
        return None
    host = parts.hostname.lower()
    try:
        port = parts.port
    except ValueError:
        return None
    host_part = f"[{host}]" if ":" in host else host  # IPv6 literals need brackets
    netloc = host_part if port is None or (scheme, port) in (("http", 80), ("https", 443)) else f"{host_part}:{port}"
    path = parts.path or "/"
    if ".." in path or "/./" in path:
        trailing = path.endswith("/")
        path = posixpath.normpath(path)
        if trailing and not path.endswith("/"):
            path += "/"
    return urlunsplit((scheme, netloc, path, parts.query, ""))


def site_key(host: str) -> str:
    host = (host or "").lower()
    return host[4:] if host.startswith("www.") else host


def same_site(url: str, base_host: str) -> bool:
    try:
        return site_key(urlsplit(url).hostname or "") == site_key(base_host)
    except ValueError:
        return False


def looks_like_page(url: str) -> bool:
    path = urlsplit(url).path.lower()
    ext = posixpath.splitext(path)[1]
    return ext not in NON_PAGE_EXTENSIONS


@dataclass
class ImageRef:
    src: str
    has_alt: bool
    alt: str | None
    raw_src: str
    line: int | None = None       # line in the page's HTML source (view-source)
    snippet: str | None = None    # the <img> tag as written


@dataclass
class Page:
    url: str
    final_url: str
    depth: int
    status_code: int | None
    elapsed_ms: float | None
    content_type: str
    headers: dict
    error: str | None = None
    is_html: bool = False
    title: str | None = None          # None = no <title> tag
    has_title_tag: bool = False
    meta_description: str | None = None
    has_meta_description: bool = False
    internal_links: list = field(default_factory=list)
    external_link_count: int = 0
    images: list = field(default_factory=list)
    redirected: bool = False
    head_line: int | None = None              # line of <head>, for title/meta locations
    title_line: int | None = None
    title_snippet: str | None = None
    meta_line: int | None = None
    meta_snippet: str | None = None
    js_rendered: bool = False                 # content looks client-side rendered (SPA shell)
    canonical: str | None = None              # <link rel="canonical"> (absolute), if the page declares one
    visible_text_chars: int = 0

    def to_dict(self) -> dict:
        return {
            "url": self.url,
            "final_url": self.final_url,
            "depth": self.depth,
            "status_code": self.status_code,
            "elapsed_ms": self.elapsed_ms,
            "content_type": self.content_type,
            "error": self.error,
            "title": self.title,
            "internal_links": len(self.internal_links),
            "external_links": self.external_link_count,
            "images": len(self.images),
            "redirected": self.redirected,
        }


@dataclass
class CrawlResult:
    start_url: str
    base_host: str
    pages: list = field(default_factory=list)           # list[Page] (HTML pages successfully parsed)
    fetched: dict = field(default_factory=dict)          # normalized url -> FetchResult (every crawl fetch)
    link_sources: dict = field(default_factory=dict)     # internal link url -> [source pages]
    link_locations: dict = field(default_factory=dict)   # link url -> [{"page","line","snippet"}]
    image_locations: dict = field(default_factory=dict)  # image url -> [{"page","line","snippet"}]
    image_sources: dict = field(default_factory=dict)    # image url -> [source pages]
    external_links: set = field(default_factory=set)
    external_images: set = field(default_factory=set)
    external_image_sources: dict = field(default_factory=dict)  # external image url -> [source pages]
    limit_reached: bool = False
    first_fetch: FetchResult | None = None


def _add_location(mapping: dict, key: str, page: str, tag) -> None:
    lst = mapping.setdefault(key, [])
    if len(lst) < MAX_LOCATIONS_PER_URL:
        lst.append({"page": page, "line": getattr(tag, "sourceline", None), "snippet": make_snippet(tag)})


def _add_source(mapping: dict, key: str, source: str) -> None:
    lst = mapping.setdefault(key, [])
    if source not in lst and len(lst) < MAX_SOURCES_PER_URL:
        lst.append(source)


def parse_page(page: Page, html: str, crawl: CrawlResult) -> None:
    soup = BeautifulSoup(html, "html.parser")

    base = page.final_url
    base_tag = soup.find("base", href=True)
    if base_tag:
        base = urljoin(page.final_url, base_tag["href"])

    # The document title lives in <head>; <title> elements inside inline SVG
    # icons are accessibility labels for the graphic and must not count.
    title_tag = None
    for candidate in soup.find_all("title"):
        if candidate.find_parent("svg") is None:
            title_tag = candidate
            break
    page.has_title_tag = title_tag is not None
    page.title = title_tag.get_text(strip=True) if title_tag is not None else None
    head = soup.find("head")
    page.head_line = getattr(head, "sourceline", None) if head is not None else None
    if title_tag is not None:
        page.title_line = title_tag.sourceline
        page.title_snippet = make_snippet(title_tag)

    meta = None
    for m in soup.find_all("meta"):
        if (m.get("name") or "").strip().lower() == "description":
            meta = m
            break
    page.has_meta_description = meta is not None
    page.meta_description = (meta.get("content") or "").strip() if meta is not None else None
    for link in soup.find_all("link"):
        rel = link.get("rel") or []
        rel = rel if isinstance(rel, list) else str(rel).split()
        if "canonical" in [r.lower() for r in rel] and link.get("href"):
            page.canonical = urljoin(page.final_url, link["href"].strip())
            break
    if meta is not None:
        page.meta_line = meta.sourceline
        page.meta_snippet = make_snippet(meta)

    seen_links: set = set()
    for a in soup.find_all("a", href=True):
        href = (a.get("href") or "").strip()
        if not href or href.startswith("#") or href.lower().startswith(SKIP_SCHEMES):
            continue
        absolute = normalize_url(urljoin(base, href))
        if not absolute:
            continue
        if same_site(absolute, crawl.base_host):
            _add_location(crawl.link_locations, absolute, page.final_url, a)
        if absolute in seen_links:
            continue
        seen_links.add(absolute)
        if same_site(absolute, crawl.base_host):
            page.internal_links.append(absolute)
            _add_source(crawl.link_sources, absolute, page.final_url)
        else:
            page.external_link_count += 1
            crawl.external_links.add(absolute)

    for img in soup.find_all("img"):
        raw = (img.get("src") or "").strip()
        lazy = (img.get("data-src") or img.get("data-lazy-src") or "").strip()
        if (not raw or raw.lower().startswith("data:")) and lazy:
            raw = lazy
        has_alt = img.has_attr("alt")
        alt = img.get("alt") if has_alt else None
        loc = {"line": img.sourceline, "snippet": make_snippet(img)}
        if not raw:
            page.images.append(ImageRef(src="", has_alt=has_alt, alt=alt, raw_src="", **loc))
            continue
        if raw.lower().startswith("data:"):
            page.images.append(ImageRef(src="(inline data URI)", has_alt=has_alt, alt=alt, raw_src=raw[:40], **loc))
            continue
        absolute = normalize_url(urljoin(base, raw))
        if not absolute:
            continue
        page.images.append(ImageRef(src=absolute, has_alt=has_alt, alt=alt, raw_src=raw, **loc))
        _add_location(crawl.image_locations, absolute, page.final_url, img)
        if same_site(absolute, crawl.base_host):
            _add_source(crawl.image_sources, absolute, page.final_url)
        else:
            crawl.external_images.add(absolute)
            _add_source(crawl.external_image_sources, absolute, page.final_url)

    # Client-side rendered (SPA) shell detection: almost no text in <body>,
    # external scripts, and an empty mount element such as <div id="root">.
    body = soup.find("body")
    if body is not None:
        for tag in body.find_all(["script", "style", "noscript", "template"]):
            tag.extract()
        page.visible_text_chars = len(body.get_text(" ", strip=True))
        has_bundle = bool(soup.find("script", src=True)) or bool(soup.find("script", attrs={"type": "module"}))
        mount = any((el.get("id") or "").lower() in SPA_ROOT_IDS and not el.get_text(strip=True)
                    for el in body.find_all(["div", "main", "app-root", "section"]))
        page.js_rendered = has_bundle and page.visible_text_chars < 200 and (mount or page.visible_text_chars < 40)


def crawl_site(client: SafeHttpClient, start_url: str, max_pages: int = 20, max_depth: int = 3,
               progress=None, cancel_event=None, first_fetch: FetchResult | None = None) -> CrawlResult:
    start = normalize_url(start_url) or start_url
    base_host = urlsplit(start).hostname or ""
    crawl = CrawlResult(start_url=start, base_host=base_host)

    queue: deque = deque([(start, 0)])
    queued: set = {start}

    while queue:
        if cancel_event is not None and cancel_event.is_set():
            break
        if len(crawl.pages) >= max_pages:
            crawl.limit_reached = bool(queue)
            break
        url, depth = queue.popleft()

        if url == start and first_fetch is not None:
            res = first_fetch
        else:
            # one short retry pair for transient 502/503/504 on inner pages
            res = client.fetch(url, method="GET", retries=2, backoff=1.0, stop=cancel_event)
        crawl.fetched[url] = res
        if crawl.first_fetch is None:
            crawl.first_fetch = res

        final = normalize_url(res.final_url) or res.final_url
        if final != url:
            crawl.fetched.setdefault(final, res)

        if res.error or res.status_code is None or res.status_code >= 400:
            continue
        if not res.is_html:
            continue
        if not same_site(final, base_host):
            # Redirected off-site: do not analyse external content.
            continue
        if final != url and final in {p.final_url for p in crawl.pages}:
            continue  # redirect to a page we already have

        page = Page(
            url=url, final_url=final, depth=depth, status_code=res.status_code,
            elapsed_ms=res.elapsed_ms, content_type=res.content_type, headers=res.headers,
            is_html=True, redirected=bool(res.redirects),
        )
        parse_page(page, res.text, crawl)
        crawl.pages.append(page)
        if progress:
            progress(len(crawl.pages), page.final_url)

        if depth < max_depth:
            for link in page.internal_links:
                if link not in queued and looks_like_page(link):
                    queued.add(link)
                    queue.append((link, depth + 1))

    if len(crawl.pages) >= max_pages and queue:
        crawl.limit_reached = True
    return crawl
