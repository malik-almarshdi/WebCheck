"""The check catalogue: what each check covers, how far it is automated, and its OWASP mapping.

"Testing practices aligned with ISTQB principles and OWASP security guidance." WebCheck is not certified
by ISTQB or OWASP; the mapping says which guidance a check is aligned with, not that a standard is met.

Automation levels:
* ``automated``: the check decides by itself from what it observed;
* ``partial``: it collects indicators and evidence, a person confirms (e.g. CSRF, file upload);
* ``manual``: listed so a report shows what still needs a person (no automated decision is claimed).
"""
from __future__ import annotations

AUTOMATED, PARTIAL, MANUAL = "automated", "partial", "manual"

# check_id: (name, category, automation, OWASP Top 10 2021, OWASP ASVS 4.0 area)
CATALOGUE = {
    # availability, content and links (M0/M1)
    "availability": ("Website availability", "Availability", AUTOMATED, "", ""),
    "response_time": ("Response time", "Performance", AUTOMATED, "", ""),
    "https": ("HTTPS in use", "Security", AUTOMATED, "A02 Cryptographic Failures", "V9.1"),
    "header_csp": ("Content-Security-Policy", "Security", AUTOMATED, "A05 Security Misconfiguration", "V14.4"),
    "header_hsts": ("Strict-Transport-Security", "Security", AUTOMATED, "A02 Cryptographic Failures", "V14.4"),
    "header_xcto": ("X-Content-Type-Options", "Security", AUTOMATED, "A05 Security Misconfiguration", "V14.4"),
    "header_xfo": ("Clickjacking protection (X-Frame-Options)", "Security", AUTOMATED,
                   "A05 Security Misconfiguration", "V14.4"),
    "broken_links": ("Broken internal links", "Links", AUTOMATED, "", ""),
    "broken_images": ("Broken images", "Images", AUTOMATED, "", ""),
    "page_title": ("Page titles", "SEO", AUTOMATED, "", ""),
    "meta_description": ("Meta descriptions", "SEO", AUTOMATED, "", ""),
    "alt_text": ("Image alt text", "Accessibility", AUTOMATED, "", ""),
    "js_rendering": ("Server-rendered content", "SEO", AUTOMATED, "", ""),
    # security, HTTP level
    "security_headers": ("Security headers", "Security", AUTOMATED, "A05 Security Misconfiguration", "V14.4"),
    "cookie_attributes": ("Cookie attributes", "Security", AUTOMATED, "A05 Security Misconfiguration", "V3.4"),
    "cors": ("Cross-origin resource sharing", "Security", AUTOMATED, "A05 Security Misconfiguration", "V14.5"),
    "transport_security": ("Transport security (TLS)", "Security", AUTOMATED, "A02 Cryptographic Failures", "V9.1"),
    "information_disclosure": ("Information disclosure", "Security", AUTOMATED, "A05 Security Misconfiguration",
                               "V14.3"),
    "xss_indicators": ("Reflected input (XSS indicators)", "Security", PARTIAL, "A03 Injection", "V5.3"),
    "sqli_indicators": ("Database error disclosure (SQL injection indicators)", "Security", PARTIAL,
                        "A03 Injection", "V5.3"),
    "xss_signed_in": ("Reflected input on signed-in pages", "Security", PARTIAL, "A03 Injection", "V5.3"),
    "exposed_files": ("Exposed sensitive files", "Security", AUTOMATED, "A05 Security Misconfiguration", "V14.3"),
    "open_redirect": ("Open redirect", "Security", PARTIAL, "A01 Broken Access Control", "V5.1.5"),
    # QA phase: single-page apps, blind SQL injection, object-level authorisation, sign-in rate limiting
    "dom_xss": ("Script injection seen in the browser (search fields, dialogs)", "Security", PARTIAL,
                "A03 Injection", "V5.3.3"),
    "sqli_boolean": ("Boolean-based SQL injection (true/false conditions)", "Security", PARTIAL,
                     "A03 Injection", "V5.3.4"),
    "idor": ("Object-level authorisation (neighbouring ids)", "Security", PARTIAL,
             "A01 Broken Access Control", "V4.2.1"),
    "login_rate_limit": ("Sign-in rate limiting (opt-in probe)", "Security", PARTIAL,
                         "A07 Identification and Authentication Failures", "V2.2.1"),
    "app_requests": ("Probes on the app's own API requests", "Security", PARTIAL, "A03 Injection", "V5.3"),
    "page_speed": ("Slow pages", "Performance", AUTOMATED, "", ""),
    "sqli_signed_in": ("Database errors on signed-in pages", "Security", PARTIAL, "A03 Injection", "V5.3"),
    # browser (Phase 5)
    "browser_console": ("Browser console errors", "Functional", AUTOMATED, "", ""),
    "browser_network": ("Failed and broken page resources", "Functional", AUTOMATED, "", ""),
    "browser_navigation": ("Navigation and page load", "Functional", AUTOMATED, "", ""),
    "forms": ("Forms and validation", "Functional", PARTIAL, "A04 Insecure Design", "V5.1"),
    "responsive_layout": ("Responsive layout (phone width)", "Functional", AUTOMATED, "", ""),
    "error_handling": ("Error pages and missing pages", "Security", AUTOMATED, "A05 Security Misconfiguration",
                       "V7.4"),
    "csrf_indicators": ("CSRF protection indicators", "Security", PARTIAL, "A01 Broken Access Control", "V4.2.2"),
    "authentication": ("Sign-in with the configured credential", "Security", AUTOMATED,
                       "A07 Identification and Authentication Failures", "V2"),
    "session_security": ("Session cookie security", "Security", AUTOMATED,
                         "A07 Identification and Authentication Failures", "V3"),
    "access_control": ("Role-specific access", "Security", AUTOMATED, "A01 Broken Access Control", "V4.1"),
    "file_upload": ("File upload validation", "Security", MANUAL, "A04 Insecure Design", "V12.1"),
    # assets (Phase 8)
    "third_party_assets": ("Third-party resources", "Assets", AUTOMATED, "A08 Software and Data Integrity Failures",
                           "V14.2"),
    "vulnerable_components": ("Known-vulnerable front-end components", "Assets", AUTOMATED,
                              "A06 Vulnerable and Outdated Components", "V14.2"),
    "licences": ("Front-end component licences", "Assets", AUTOMATED, "", ""),
    # API (Phase 6)
    "api_spec": ("API specification", "API", AUTOMATED, "", ""),
    "api_contract": ("API status codes and response schemas", "API", AUTOMATED, "", ""),
    "api_auth": ("API authentication and authorisation", "API", AUTOMATED, "API2 Broken Authentication",
                 "V13.1"),
    "api_errors": ("API error handling and input validation", "API", AUTOMATED, "A05 Security Misconfiguration",
                   "V13.2"),
    "api_performance": ("API response times", "API", AUTOMATED, "", ""),
}


def describe(check_id: str) -> dict:
    name, category, automation, owasp, asvs = CATALOGUE.get(check_id, (check_id, "", AUTOMATED, "", ""))
    return {"check_id": check_id, "name": name, "category": category, "automation": automation,
            "owasp_top10": owasp, "asvs": asvs}


def coverage(checks: list[dict]) -> list[dict]:
    """The checks a scan ran (with their status), plus the manual ones it could not decide."""
    ran = {c["check_id"] for c in checks}
    out = []
    for c in checks:
        d = describe(c["check_id"])
        if c["check_id"] not in CATALOGUE:                    # a check the catalogue does not list: its own labels
            d.update(name=c.get("name") or d["name"], category=c.get("category") or "")
        out.append({**d, "status": c.get("status"), "summary": c.get("summary", "")})
    for cid, (_, _, automation, _, _) in CATALOGUE.items():
        if automation == MANUAL and cid not in ran:
            out.append({**describe(cid), "status": "manual", "summary": "Needs a person: not decided automatically."})
    return out
