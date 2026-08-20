#!/usr/bin/env python3
"""
Wolf Hunter - Tool Fallback Engine
==================================

When a security tool is missing or fails, we don't just skip the step — we try
an equivalent tool instead. Because every tool has a *different* command-line
syntax, we cannot simply re-run the original arguments against a different
binary. Instead we:

  1. Group interchangeable tools into "families" (e.g. port scanners).
  2. Normalize the original command into a small intent dict
     (e.g. {"target": "1.2.3.4", "ports": "1-1000"}).
  3. Rebuild a *correct* command for each alternative tool from that intent.

`get_alternatives(primary_tool, original_args)` returns an ordered list of
(alt_tool, alt_args) candidates. The ToolExecutor then picks the first one that
is actually installed and runs it.

Design notes / honesty:
  - We only substitute where a sensible equivalent command can be built. If we
    can't confidently extract what we need (e.g. no URL found), that alternative
    is skipped rather than guessed.
  - Different tools emit different output formats. A module that parses a very
    tool-specific format (e.g. nmap's grepable output) may not fully parse an
    alternative's output, but the alternative still runs and its output is shown
    live and recorded — far better than silently skipping the whole step.
"""

import re

# ── Token classifiers ────────────────────────────────────────────────
_IP_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+"
    r"[a-zA-Z]{2,63}$"
)
_DNS_RECORD_TYPES = {"A", "AAAA", "MX", "NS", "TXT", "CNAME", "ANY", "SOA", "PTR", "SRV"}


def _is_flag(tok):
    return isinstance(tok, str) and tok.startswith("-")


def _is_url(tok):
    return isinstance(tok, str) and (tok.startswith("http://") or tok.startswith("https://"))


def _strip_scheme(url):
    return re.sub(r"^https?://", "", url).rstrip("/")


def _find_url(args):
    for a in args:
        if _is_url(a):
            return a
    return None


def _find_host(args):
    """Last non-flag token that looks like an IP or domain (typical target position)."""
    host = None
    for a in args:
        if _is_flag(a):
            continue
        if _is_url(a):
            host = _strip_scheme(a).split("/")[0]
        elif _IP_RE.match(a) or _DOMAIN_RE.match(a):
            host = a
    return host


def _find_wordlist(args):
    for i, a in enumerate(args):
        if a in ("-w", "--wordlist") and i + 1 < len(args):
            return args[i + 1]
    for a in args:
        if isinstance(a, str) and a.endswith((".txt", ".lst")):
            return a
    return None


def _find_dns(args):
    domain, rtype = None, None
    for a in args:
        if _is_flag(a):
            continue
        up = a.upper() if isinstance(a, str) else ""
        if up in _DNS_RECORD_TYPES:
            rtype = up
        elif _is_url(a):
            domain = _strip_scheme(a).split("/")[0]
        elif _DOMAIN_RE.match(a) or _IP_RE.match(a):
            domain = a
    return domain, rtype


def _split_hostport(args):
    """Return (host, port) for SSL-style targets like example.com:443."""
    for a in args:
        if _is_flag(a):
            continue
        cand = _strip_scheme(a).split("/")[0] if _is_url(a) else a
        if ":" in cand:
            h, _, p = cand.partition(":")
            if (_IP_RE.match(h) or _DOMAIN_RE.match(h)) and p.isdigit():
                return h, p
        if _IP_RE.match(cand) or _DOMAIN_RE.match(cand):
            return cand, "443"
    return None, None


# Default browser-like User-Agent used for HTTP alternatives so servers that
# reject bare tool agents still respond.
_DEFAULT_UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36"


def _wants_deep(args):
    """
    Detect whether the original command expressed 'deep/aggressive/full' intent
    so alternative tools can match that aggressiveness instead of using basic
    defaults. Looks for common full-coverage / brute / aggressive flags.
    """
    deep_markers = {
        "-p-", "--full", "--all", "-a", "-A", "--brute", "--active",
        "--deep", "--aggressive", "-rr", "--recursion",
    }
    for a in args:
        if not isinstance(a, str):
            continue
        low = a.lower()
        if a in deep_markers or low in {"-p-", "--full", "--all"}:
            return True
        # nmap full port range expressed as -p1-65535 / -p 1-65535
        if low.replace(" ", "") in {"-p1-65535", "1-65535"}:
            return True
    return False


def _wants_full_ports(args):
    """True when the original nmap-style command asked for the full port range."""
    for i, a in enumerate(args):
        if not isinstance(a, str):
            continue
        if a == "-p-":
            return True
        low = a.replace(" ", "")
        if low in {"-p1-65535", "-p0-65535"}:
            return True
        if a == "-p" and i + 1 < len(args) and str(args[i + 1]).replace(" ", "") in {"1-65535", "0-65535"}:
            return True
    return False


# ── Tool families ────────────────────────────────────────────────────
# Each family: ordered member list + builders that turn an intent into args.

def _http_family(primary, args):
    url = _find_url(args) or _find_host(args)
    if not url:
        return {}
    if not _is_url(url):
        url = "http://" + url
    head = any(a in ("-I", "--head", "--spider") for a in args)
    # wget advanced: --server-response shows response headers, --content-on-error
    # still writes the body on 4xx/5xx, timeout + retries for reliability, and a
    # browser UA so hardened servers respond. Output still goes to stdout
    # (-qO- for body, -S/--spider header-only) to preserve existing behavior.
    return {
        "curl": (["-sSL", "-I", "-A", _DEFAULT_UA, url] if head
                 else ["-sSL", "-A", _DEFAULT_UA, url]),
        "wget": (["-q", "-S", "--spider",
                  "--timeout=20", "--tries=2", "-U", _DEFAULT_UA, url] if head
                 else ["--server-response", "--content-on-error",
                       "--timeout=20", "--tries=2", "-U", _DEFAULT_UA,
                       "-qO-", url]),
    }


def _dns_family(primary, args):
    domain, rtype = _find_dns(args)
    if not domain:
        return {}
    out = {}
    out["dig"] = ([domain, rtype, "+short"] if rtype else [domain, "+short"])
    # host/nslookup advanced: when no explicit record type was requested, query a
    # broad set (A, AAAA, MX, NS, TXT, SOA) instead of just the default A record.
    if rtype:
        out["host"] = ["-t", rtype, domain]
        out["nslookup"] = [f"-type={rtype}", domain]
    else:
        # `host -a` performs an ANY/verbose lookup covering all record types.
        out["host"] = ["-a", domain]
        # nslookup can't multiplex types in one invocation; ANY is the closest
        # single-command broad query.
        out["nslookup"] = ["-type=ANY", domain]
    return out


def _subdomain_family(primary, args):
    domain = _find_host(args)
    if not domain:
        return {}
    deep = _wants_deep(args)
    # amass advanced: active enumeration + brute force for deep intent (with a
    # per-resolution timeout), otherwise fast passive collection.
    amass_args = (["enum", "-active", "-brute", "-timeout", "10", "-d", domain]
                  if deep else ["enum", "-passive", "-timeout", "10", "-d", domain])
    return {
        # subfinder -all uses every passive source for maximum coverage.
        "subfinder": ["-all", "-silent", "-d", domain],
        "amass": amass_args,
        # assetfinder --subs-only keeps output parseable (bare subdomains, all sources).
        "assetfinder": ["--subs-only", domain],
        # findomain -q keeps output parseable; -r resolves discovered hosts for deeper intent.
        "findomain": (["-t", domain, "-r", "-q"] if deep else ["-t", domain, "-q"]),
    }


def _portscan_family(primary, args):
    host = _find_host(args)
    if not host:
        return {}
    # Try to preserve a top-ports hint if present.
    top = None
    for i, a in enumerate(args):
        if a == "--top-ports" and i + 1 < len(args):
            top = args[i + 1]
    full_ports = _wants_full_ports(args)
    nmap_args = ["-sV", "-sC", "-A", "-Pn"]
    if full_ports:
        nmap_args.append("-p-")
    elif top:
        nmap_args += ["--top-ports", top]
    nmap_args.append(host)
    # masscan advanced: full 1-65535 range when the original asked for -p-,
    # otherwise a broad top range; --banners grabs service banners; --rate 1000.
    masscan_ports = "1-65535" if full_ports else "1-10000"
    # rustscan advanced: higher --ulimit for speed and pass-through to nmap
    # (-sV -sC -A) so the wrapped scan is as thorough as the primary.
    return {
        "nmap": nmap_args,
        "masscan": [host, "-p", masscan_ports, "--rate", "1000", "--banners"],
        "rustscan": ["-a", host, "--ulimit", "5000", "--", "-sV", "-sC", "-A"],
    }


def _dirbust_family(primary, args):
    url = _find_url(args) or _find_host(args)
    wl = _find_wordlist(args)
    if not url or not wl:
        return {}
    if not _is_url(url):
        url = "http://" + url
    base = url.rstrip("/")
    # Advanced dir-busting across alternatives: extension fuzzing, recursion,
    # auto-calibration of filters, follow redirects (-r), and higher concurrency.
    return {
        "gobuster": ["dir", "-u", url, "-w", wl, "-q"],
        # ffuf: extensions, recursion depth 2, auto-calibrate, match all codes but
        # filter 404s, 50 threads, follow redirects. Keep -s (silent).
        "ffuf": ["-u", f"{base}/FUZZ", "-w", wl,
                 "-e", ".php,.html,.js,.json,.txt,.bak",
                 "-recursion", "-recursion-depth", "2",
                 "-ac", "-mc", "all", "-fc", "404",
                 "-t", "50", "-r", "-s"],
        # feroxbuster: extensions, recursion depth 2, filter 404s, auto-tune, follow redirects.
        "feroxbuster": ["-u", url, "-w", wl,
                        "-x", "php,html,js,json,txt,bak",
                        "--depth", "2", "-C", "404", "--auto-tune", "-r",
                        "--silent"],
        # dirb: extension list, follow redirects (-r), non-recursive off -> use -w (don't stop on warning).
        "dirb": [url, wl, "-X", ".php,.html,.js,.txt,.bak", "-r", "-w"],
        # wfuzz: hide 404s, 50 threads, follow redirects (-L).
        "wfuzz": ["-w", wl, "--hc", "404", "-t", "50", "-L", f"{base}/FUZZ"],
    }


def _ssl_family(primary, args):
    host, port = _split_hostport(args)
    if not host:
        return {}
    hostport = f"{host}:{port}"
    # sslyze advanced: explicit full probe set (all TLS/SSL versions + common
    # vulnerability checks) instead of just --regular.
    sslyze_args = [
        "--certinfo", "--tlsv1", "--tlsv1_1", "--tlsv1_2", "--tlsv1_3",
        "--sslv2", "--sslv3", "--reneg", "--resum", "--heartbleed",
        "--robot", "--compression", "--fallback", hostport,
    ]
    # testssl advanced: --full runs every test, -U checks all vulnerabilities,
    # --quiet trims banner noise, --color 0 keeps output parseable.
    testssl_args = ["--full", "-U", "--quiet", "--color", "0", hostport]
    return {
        "sslscan": [hostport],
        "sslyze": sslyze_args,
        "testssl.sh": testssl_args,
        "testssl": testssl_args,
    }


# order matters: first available alternative wins
_FAMILIES = [
    (["curl", "wget"], _http_family),
    (["dig", "host", "nslookup"], _dns_family),
    (["subfinder", "amass", "assetfinder", "findomain"], _subdomain_family),
    (["nmap", "masscan", "rustscan"], _portscan_family),
    (["gobuster", "ffuf", "feroxbuster", "dirb", "wfuzz"], _dirbust_family),
    (["sslscan", "sslyze", "testssl.sh", "testssl"], _ssl_family),
]


def get_alternatives(primary_tool, original_args):
    """
    Return an ordered list of (alt_tool, alt_args) for the given primary tool,
    excluding the primary itself. Empty list if the tool has no known family or
    no equivalent command could be built from the original args.
    """
    original_args = list(original_args or [])
    for members, builder in _FAMILIES:
        if primary_tool not in members:
            continue
        try:
            built = builder(primary_tool, original_args) or {}
        except Exception:
            built = {}
        alternatives = []
        for tool in members:
            if tool == primary_tool:
                continue
            alt_args = built.get(tool)
            if alt_args is not None:
                alternatives.append((tool, alt_args))
        return alternatives
    return []
