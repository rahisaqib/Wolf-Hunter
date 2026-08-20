#!/usr/bin/env python3
"""
Wolf Hunter - Adaptive Scan Planner
====================================

Given the target profile produced by TargetAnalyzer (what kind of site it is and
how it works), decide which scanner modules are worth running and which can be
skipped — so a scan of, say, a static brochure site doesn't waste time firing
SQLi/XSS/CSRF/file-upload/auth modules that can't possibly apply.

`build_plan(target_info, config)` returns:
    {
      "adaptive":   bool,                  # was adaptive planning applied
      "profile":    {type, summary, ...},  # echoed from target_info
      "skipped":    { module_label: reason },
      "focus":      [ human-readable focus areas ],
    }

The orchestrator consults `plan["skipped"]` and skips those module labels,
printing the reason. Deep mode (or --no-adaptive) runs everything.

Module labels here MUST match the labels used in ScanOrchestrator._run_phase.
"""

# Modules that always run — they are cheap and universally useful, or they are
# what *produces* the intelligence the rest of the scan relies on.
_ALWAYS_RUN = {
    "Reconnaissance", "Tech Detection", "Endpoint Discovery",
    "SSL/TLS Testing", "Vulnerability Scan", "Config Audit", "Log Analysis",
    "SAST Analysis", "SCA Analysis", "OWASP Checker", "Threat Modeling",
    "DAST Analysis",
}


def build_plan(target_info, config):
    target_info = target_info or {}
    scan_mode = (config or {}).get("scan_mode", "standard")
    adaptive = bool((config or {}).get("adaptive", True))

    profile = target_info.get("profile", {"type": "Unknown", "summary": "", "signals": []})
    skipped = {}
    focus = []

    # Deep mode or adaptive disabled → run everything, no skips.
    if not adaptive or scan_mode == "deep":
        return {
            "adaptive": False,
            "profile": profile,
            "skipped": {},
            "focus": ["Full scan — every module runs (deep mode or adaptive disabled)."],
        }

    cms = target_info.get("cms")
    is_api = bool(target_info.get("is_api"))
    is_spa = bool(target_info.get("is_spa"))
    is_static = bool(target_info.get("is_static")) and not cms and not is_api and not is_spa
    is_ip = bool(target_info.get("is_ip"))
    has_login = bool(target_info.get("has_login"))
    has_forms = bool(target_info.get("has_forms"))
    allow_brute = bool((config or {}).get("allow_brute_force"))

    # ── Structure-probe results: only test what actually exists ──
    login_urls = target_info.get("login_urls") or []
    admin_urls = target_info.get("admin_urls") or []
    api_endpoints = target_info.get("api_endpoints") or []
    # A real login/auth surface exists?
    login_found = bool(login_urls or admin_urls or has_login)
    # A real API surface exists?
    api_found = bool(is_api or api_endpoints or target_info.get("has_api"))
    # Something that can actually take injection (forms / params / API)?
    injectable = bool(target_info.get("injectable_surface") or api_found or cms or has_forms)

    # Is there a dynamic, attackable web surface?
    dynamic_web = bool(target_info.get("is_dynamic") or cms or has_forms or login_found)

    def skip(label, reason):
        skipped[label] = reason

    # ── Subdomain takeover: only makes sense for a domain, not a bare IP ──
    if is_ip:
        skip("Subdomain Takeover", "target is a bare IP — no subdomains to check")

    # ── CMS scanner: only if a CMS was actually detected ──
    if not cms:
        skip("CMS Scanner", "no CMS detected on target")
    else:
        focus.append(f"{cms}-specific vulnerability scanning")

    # ── Network-service / container surface: skip for a plain web host ──
    # (only relevant for an IP target or when risky services are expected).
    if not is_ip:
        skip("Network Services", "web URL target — no exposed SMB/SNMP/FTP/SSH surface expected")
        skip("Container Scan", "no container/orchestration surface detected on a web target")

    # ── API target: structured data, not HTML — UI attacks are N/A ──
    if is_api:
        focus.append("API auth, access control & injection (SQL/NoSQL/command)")
        skip("XSS Testing", "API returns structured data (no HTML rendering) — reflected/stored XSS N/A")
        skip("CSRF Testing", "token-based API — classic form CSRF not applicable")
        skip("File Upload Testing", "no HTML upload forms on a pure API surface")
        if not cms:
            skip("CMS Scanner", "API endpoint, not a CMS")

    # ── SPA: front-end shell; real surface is the backing API ──
    if is_spa and not is_api:
        focus.append("discovering & probing the backing API endpoints")

    # ── Static site: no dynamic attack surface — skip the dynamic battery ──
    if is_static:
        focus.append("TLS/headers/misconfiguration & exposed-file checks (static site)")
        for label, reason in [
            ("SQLi Testing", "no dynamic/server-side surface detected"),
            ("XSS Testing", "no dynamic input/reflection detected"),
            ("Advanced Injection", "no dynamic/server-side surface (NoSQL/SSTI/XXE N/A)"),
            ("Fuzz Testing", "no dynamic parameters to fuzz on a static site"),
            ("OAST Blind Testing", "no server-side execution surface for blind/OOB payloads"),
            ("CSRF Testing", "no forms/session on a static site"),
            ("API Testing", "no API surface detected"),
            ("Auth Testing", "no authentication surface detected"),
            ("Access Control", "no authenticated/role surface detected"),
            ("File Upload Testing", "no upload forms detected"),
            ("Business Logic", "no dynamic workflows to exercise"),
            ("IAST Analysis", "no dynamic execution surface to instrument"),
            ("DAST Analysis", "static content — dynamic analysis adds little"),
        ]:
            skip(label, reason)

    # ── Non-static targets: gate on the ACTUAL discovered structure ──
    if not is_static:
        # Auth / access-control need a real login or API surface.
        if not (login_found or api_found or cms):
            skip("Auth Testing", "no login page or auth surface found on the site")
            skip("Access Control", "no authenticated/role-based surface found")
        else:
            where = login_urls[0] if login_urls else ("API" if api_found else "detected surface")
            focus.append(f"authentication & access-control testing ({where})")

        # API testing needs an API. Keep it for SPAs (they have a backing API).
        if not api_found and not is_spa and "API Testing" not in skipped:
            skip("API Testing", "no API endpoints discovered on the target")
        elif api_found:
            focus.append("API endpoint testing")

        # Injection / fuzzing need something injectable (form, param, or API).
        if not injectable:
            for label, reason in [
                ("SQLi Testing", "no forms, query params, or API inputs found to inject into"),
                ("Advanced Injection", "no injectable inputs found (NoSQL/SSTI/XXE need parameters)"),
                ("Fuzz Testing", "no parameters/inputs discovered to fuzz"),
                ("OAST Blind Testing", "no injectable inputs for blind/out-of-band payloads"),
            ]:
                if label not in skipped:
                    skip(label, reason)

    # ── Brute force: needs a login/auth surface AND user opt-in ──
    if "Brute Force" not in skipped:
        if not allow_brute:
            skip("Brute Force", "brute force not enabled (use --brute-force)")
        elif not (login_found or api_found or cms or is_ip):
            skip("Brute Force", "no login page or service surface found to brute force")
        elif login_urls:
            focus.append(f"brute-force against discovered login ({login_urls[0]})")

    if dynamic_web and not is_static and not is_api and injectable:
        focus.append("injection, XSS, CSRF & upload testing")

    if not focus:
        focus.append("standard testing based on detected surface")

    return {
        "adaptive": True,
        "profile": profile,
        "skipped": skipped,
        "focus": focus,
    }
