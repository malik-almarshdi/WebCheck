"""On-page checks: <title>, meta description and image alt attributes."""
from __future__ import annotations

from collections import defaultdict

from .crawler import CrawlResult
from .findings import INFO, LOW, MEDIUM, CheckResult, Finding, status_from_findings

TITLE_MAX = 60
META_MAX = 160


def check_titles(crawl: CrawlResult) -> CheckResult:
    check = CheckResult("page_title", "Page titles", "SEO")
    by_title = defaultdict(list)
    page_by_url = {p.final_url: p for p in crawl.pages}
    for page in crawl.pages:
        if not page.has_title_tag:
            check.findings.append(Finding(
                "page_title", "Missing page title", "SEO", MEDIUM, page.final_url,
                "The page has no <title> tag. Browsers, bookmarks and search engines rely on it.",
                "Add a unique, descriptive <title> (around 50–60 characters) inside the page's <head>.",
                locations=[{"page": page.final_url, "line": page.head_line,
                            "where": "<head> section – no <title> element" if page.head_line
                            else "Document has no <head> and no <title> element"}],
            ))
        elif not page.title:
            check.findings.append(Finding(
                "page_title", "Empty page title", "SEO", MEDIUM, page.final_url,
                "The page has a <title> tag but it is empty.",
                "Write a unique, descriptive title (around 50–60 characters) for this page.",
                locations=[{"page": page.final_url, "line": page.title_line, "snippet": page.title_snippet}],
            ))
        else:
            by_title[page.title].append(page.final_url)
            if len(page.title) > TITLE_MAX:
                check.findings.append(Finding(
                    "page_title", "Long page title", "SEO", INFO, page.final_url,
                    f"The title is {len(page.title)} characters and may be truncated in search results.",
                    f"Keep titles under about {TITLE_MAX} characters.", evidence=page.title[:120],
                    locations=[{"page": page.final_url, "line": page.title_line, "snippet": page.title_snippet}],
                ))
    for title, urls in by_title.items():
        # URLs that declare one canonical page are one page (e.g. /login and /login?next=…): not duplicates
        distinct = {page_by_url[u].canonical or u for u in urls}
        if len(urls) > 1 and len(distinct) > 1:
            check.findings.append(Finding(
                "page_title", "Duplicate page title", "SEO", LOW, urls[0],
                f"{len(urls)} pages share the same title, which makes them hard to tell apart in search results.",
                "Give each page a unique title that describes its specific content.",
                evidence=f'"{title[:80]}" on: ' + ", ".join(urls[:5]),
                locations=[{"page": u, "line": page_by_url[u].title_line, "snippet": page_by_url[u].title_snippet}
                           for u in urls[:10]],
            ))
    missing = sum(1 for f in check.findings if f.issue_type in ("Missing page title", "Empty page title"))
    check.summary = f"{len(crawl.pages) - missing}/{len(crawl.pages)} pages have a title"
    check.tested = len(crawl.pages)
    check.status = status_from_findings(check.findings)
    return check


def check_meta_descriptions(crawl: CrawlResult) -> CheckResult:
    check = CheckResult("meta_description", "Meta descriptions", "SEO")
    ok = 0
    for page in crawl.pages:
        if not page.has_meta_description:
            check.findings.append(Finding(
                "meta_description", "Missing meta description", "SEO", LOW, page.final_url,
                "The page has no <meta name=\"description\"> tag; search engines will pick a snippet on their own.",
                "Add <meta name=\"description\" content=\"…\"> with a 120–160 character summary of the page.",
                locations=[{"page": page.final_url, "line": page.head_line,
                            "where": "<head> section – no <meta name=\"description\"> element"}],
            ))
        elif not page.meta_description:
            check.findings.append(Finding(
                "meta_description", "Empty meta description", "SEO", LOW, page.final_url,
                "The meta description tag exists but its content is empty.",
                "Fill in the content attribute with a 120–160 character summary of the page.",
                locations=[{"page": page.final_url, "line": page.meta_line, "snippet": page.meta_snippet}],
            ))
        else:
            ok += 1
            if len(page.meta_description) > META_MAX:
                check.findings.append(Finding(
                    "meta_description", "Long meta description", "SEO", INFO, page.final_url,
                    f"The meta description is {len(page.meta_description)} characters and may be truncated.",
                    f"Keep meta descriptions under about {META_MAX} characters.",
                    locations=[{"page": page.final_url, "line": page.meta_line, "snippet": page.meta_snippet}],
                ))
    check.summary = f"{ok}/{len(crawl.pages)} pages have a meta description"
    check.tested = len(crawl.pages)
    check.status = status_from_findings(check.findings)
    return check


def check_alt_text(crawl: CrawlResult) -> tuple[CheckResult, int]:
    check = CheckResult("alt_text", "Image alt text", "Accessibility")
    total_missing = 0
    total_images = 0
    for page in crawl.pages:
        total_images += len(page.images)
        missing = [img for img in page.images if not img.has_alt]
        if not missing:
            continue
        total_missing += len(missing)
        examples = ", ".join((img.raw_src or "(no src)")[:80] for img in missing[:5])
        check.findings.append(Finding(
            "alt_text", "Images missing alt attribute", "Accessibility", LOW, page.final_url,
            f"{len(missing)} image(s) on this page have no alt attribute, so screen-reader users get no description.",
            "Add alt=\"…\" describing each meaningful image. For purely decorative images use an empty alt=\"\".",
            source_page=page.final_url,
            evidence=examples + (" …" if len(missing) > 5 else ""),
            locations=[{"page": page.final_url, "line": img.line, "snippet": img.snippet} for img in missing[:20]],
        ))
    check.summary = f"{total_images - total_missing}/{total_images} images have an alt attribute"
    check.tested = total_images
    check.status = status_from_findings(check.findings)
    return check, total_missing


def check_js_rendering(crawl: CrawlResult) -> CheckResult:
    """Flag pages whose HTML is an empty shell filled in by JavaScript.

    WebCheck analyses the HTML the server sends (like most crawlers and link
    previews do), so on such pages it can only see what is in that shell.
    """
    check = CheckResult("js_rendering", "Server-rendered content", "SEO")
    spa = [p for p in crawl.pages if p.js_rendered]
    for page in spa:
        check.findings.append(Finding(
            "js_rendering", "JavaScript-rendered page", "SEO", INFO, page.final_url,
            f"The HTML of this page contains almost no visible text ({page.visible_text_chars} characters) and loads "
            "a JavaScript bundle that builds the content in the browser. WebCheck analyses the HTML the server sends "
            "and does not run JavaScript, so links and images added later by scripts are not checked.",
            "If search visibility matters, consider server-side rendering or pre-rendering (e.g. Next.js/Nuxt SSR, "
            "static generation), or at least put the title, description and main links in the initial HTML.",
            locations=[{"page": page.final_url, "where": "<body> – content is injected by JavaScript"}],
        ))
    check.summary = (f"{len(spa)} of {len(crawl.pages)} pages are JavaScript-rendered shells"
                     if spa else "Content is present in the server HTML")
    check.tested = len(crawl.pages)
    check.status = status_from_findings(check.findings)
    return check
