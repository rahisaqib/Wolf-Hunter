#!/usr/bin/env python3
"""Wolf Hunter platform — worker tool set.

Every worker gets a ToolBox bound to its task and intent. All actions are
scope-checked (for URLs), throttled, recorded as activity, and their results
are plain dicts the agent can reason about.
"""

import importlib
import subprocess
import sys

import requests

from server.scope import ScopeError
from server.settings import PROJECT_ROOT

if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

try:  # keep self-signed target certificates quiet during pentesting
    requests.packages.urllib3.disable_warnings()  # type: ignore[attr-defined]
except Exception:
    pass

# Curated map of Wolf-Hunter modules exposed as a worker tool.
# label -> (python module path, class name)
MODULE_REGISTRY = {
    "Reconnaissance": ("modules.recon", "ReconModule"),
    "Tech Detection": ("modules.tech_detection", "TechDetection"),
    "Port Scanning": ("modules.port_scanner", "PortScanner"),
    "Endpoint Discovery": ("modules.endpoint_discovery", "EndpointDiscovery"),
    "Deep Crawl & API Discovery": ("modules.deep_crawler", "DeepCrawler"),
    "Subdomain Takeover": ("modules.subdomain_takeover", "SubdomainTakeover"),
    "SSL/TLS Testing": ("modules.ssl_tester", "SSLTester"),
    "CMS Scanner": ("modules.cms_scanner", "CMSScanner"),
    "SAST Analysis": ("modules.sast_analyzer", "SASTAnalyzer"),
    "SCA Analysis": ("modules.sca_analyzer", "SCAAnalyzer"),
    "DAST Analysis": ("modules.dast_analyzer", "DASTAnalyzer"),
    "API Testing": ("modules.api_tester", "APITester"),
    "CSRF Testing": ("modules.csrf_tester", "CSRFTester"),
    "Vulnerability Scan": ("modules.vuln_scanner", "VulnScanner"),
    "Config Audit": ("modules.config_auditor", "ConfigAuditor"),
    "Log Analysis": ("modules.log_analyzer", "LogAnalyzer"),
    "SQLi Testing": ("modules.sqli_tester", "SQLiTester"),
    "XSS Testing": ("modules.xss_tester", "XSSTester"),
    "Advanced Injection": ("modules.advanced_injection", "AdvancedInjection"),
    "Fuzz Testing": ("modules.fuzzer", "Fuzzer"),
    "OAST Blind Testing": ("modules.oast_tester", "OASTTester"),
    "Auth Testing": ("modules.auth_tester", "AuthTester"),
    "Access Control": ("modules.access_control_tester", "AccessControlTester"),
    "JWT/OAuth Testing": ("modules.jwt_tester", "JWTTester"),
    "File Upload Testing": ("modules.file_upload_tester", "FileUploadTester"),
    "Brute Force": ("modules.brute_forcer", "BruteForcer"),
    "Network Services": ("modules.network_scanner", "NetworkScanner"),
    "Container Scan": ("modules.container_scanner", "ContainerScanner"),
    "Business Logic": ("modules.business_logic", "BusinessLogicTester"),
    "OWASP Checker": ("modules.owasp_checker", "OWASPChecker"),
    "Threat Modeling": ("modules.threat_modeler", "ThreatModeler"),
}

_AUTO_THROTTLE_SHIM = None


class _ScopeGuardShim:
    """Minimal adapter so Wolf-Hunter modules can use our TaskScope as scope_guard."""

    def __init__(self, scope):
        self._scope = scope
        self.authorized = True

    def throttle(self):
        self._scope.throttle()

    def is_in_scope(self, target):
        return self._scope.is_in_scope(target)


class ToolBox:
    """The tools a worker can call for one intent."""

    TOOL_NAMES = (
        "http_fetch", "run_shell", "run_wolf_module",
        "record_asset", "record_fact", "record_finding", "finish_intent",
    )

    def __init__(self, task, intent_id, store, settings, scope, exp_graph, asset_graph,
                 auth=None):
        self.task = task
        self.intent_id = intent_id
        self.store = store
        self.settings = settings
        self.scope = scope
        self.exp = exp_graph
        self.assets = asset_graph
        self.auth = auth

    # ── tool documentation for the worker prompt ────────────────
    def tool_docs(self):
        return [
            {"name": "http_fetch",
             "args": {"url": "http(s) URL in scope", "method": "GET|POST|...",
                      "headers": "optional object", "body": "optional string"},
             "description": "Send an HTTP request (scope-checked, throttled), store it as traffic, return a body snippet and traffic_id. When the task has a grey-box session, its cookies or bearer header are attached automatically."},
            {"name": "run_shell",
             "args": {"command": "command string", "timeout": "optional seconds (<=300)"},
             "description": "Run a shell command (installed CLI tools). Output truncated; dangerous commands are blocked."},
            {"name": "run_wolf_module",
             "args": {"module": "one of: " + ", ".join(sorted(MODULE_REGISTRY))},
             "description": "Run an existing Wolf-Hunter scanning module and record its findings automatically."},
            {"name": "record_asset",
             "args": {"kind": "root_domain|subdomain|ip|service|app|endpoint",
                      "value": "asset value", "parent_id": "optional", "data": "optional object"},
             "description": "Add/update an asset in the shared asset graph, anchored to this intent."},
            {"name": "record_fact",
             "args": {"title": "fact title", "body": "evidence/observation", "asset_ids": "optional list"},
             "description": "Record an observation derived from tool output."},
            {"name": "record_finding",
             "args": {"title": "...", "severity": "critical|high|medium|low|info",
                      "description": "...", "endpoint": "...", "remediation": "...",
                      "owasp": "...", "cvss": "number", "traffic_id": "optional",
                      "evidence_quote": "optional verbatim quote"},
             "description": "Record a vulnerability finding; links captured traffic as evidence when traffic_id is given."},
            {"name": "finish_intent",
             "args": {"status": "done|failed|skipped", "summary": "...",
                      "next_intents": "optional [{'title','description'}]"},
             "description": "Complete this intent and optionally suggest follow-up intents."},
        ]

    # ── entry point ─────────────────────────────────────────────
    def execute(self, name, args):
        args = args if isinstance(args, dict) else {}
        try:
            result = self._dispatch(name, args)
        except ScopeError as e:
            result = {"ok": False, "error": f"blocked by scope guard: {e}"}
        except KeyError as e:
            result = {"ok": False, "error": f"missing argument: {e}"}
        except Exception as e:
            result = {"ok": False, "error": f"{type(e).__name__}: {e}"}

        summary = str(args.get("url") or args.get("command") or args.get("module")
                      or args.get("title") or args.get("kind") or "")
        self.store.add_activity(
            self.task["id"], kind="tool", actor="worker",
            message=f"{name} {summary}".strip()[:300],
            data={"tool": name, "intent_id": self.intent_id,
                  "ok": bool(result.get("ok")),
                  "error": (result.get("error") or "")[:300]},
        )
        return result

    def _dispatch(self, name, args):
        if name == "http_fetch":
            return self._http_fetch(args)
        if name == "run_shell":
            return self._run_shell(args)
        if name == "run_wolf_module":
            return self._run_wolf_module(args)
        if name == "record_asset":
            return self._record_asset(args)
        if name == "record_fact":
            return self._record_fact(args)
        if name == "record_finding":
            return self._record_finding(args)
        if name == "finish_intent":
            return self._finish_intent(args)
        if name == "finish":
            return self._finish_intent(args)
        raise ValueError(f"unknown tool '{name}'")

    # ── tools ───────────────────────────────────────────────────
    def _http_fetch(self, args):
        url = str(args.get("url") or "").strip()
        if not url:
            return {"ok": False, "error": "url is required"}
        if "://" not in url:
            url = "http://" + url
        parsed = self.scope.check_url(url)

        method = str(args.get("method") or "GET").upper()
        headers = args.get("headers") if isinstance(args.get("headers"), dict) else {}
        body = args.get("body")
        self.scope.throttle()

        send = requests.request
        if self.auth is not None and getattr(self.auth, "session", None) is not None:
            send = self.auth.request  # authenticated grey-box session (cookies/bearer)
        resp = send(
            method, url, headers={str(k): str(v) for k, v in headers.items()},
            data=body if body not in (None, "") else None,
            timeout=self.settings.request_timeout, verify=False,
            allow_redirects=bool(args.get("follow_redirects", True)),
        )
        text = resp.text or ""
        traffic = self.store.add_traffic(
            task_id=self.task["id"], source="http_fetch", method=method, url=url,
            req_headers={str(k): str(v) for k, v in headers.items()},
            req_body=str(body or "")[:8000], status=resp.status_code,
            resp_headers=dict(resp.headers), resp_body=text[:60000],
            note=str(args.get("note") or ""),
        )

        # Coverage: anchor this intent to the endpoint asset we just touched.
        try:
            asset = self.assets.record_endpoint(
                self.task.get("company", "default"),
                f"{parsed.scheme}://{parsed.netloc}{parsed.path or '/'}")
            if asset:
                self.store.add_anchor(self.intent_id, asset["id"])
        except Exception:
            pass

        return {
            "ok": True,
            "traffic_id": traffic["id"],
            "status": resp.status_code,
            "content_type": resp.headers.get("Content-Type", ""),
            "headers": {k: v for k, v in list(resp.headers.items())[:30]},
            "length": len(resp.content or b""),
            "body_snippet": text[:3000],
        }

    def _run_shell(self, args):
        command = str(args.get("command") or "").strip()
        if not command:
            return {"ok": False, "error": "command is required"}
        lowered = command.lower()
        for pattern in self.settings.blocked_shell_patterns:
            if pattern and pattern.lower() in lowered:
                return {"ok": False, "error": f"command blocked by policy (pattern '{pattern}')"}
        try:
            timeout = int(args.get("timeout") or 60)
        except (TypeError, ValueError):
            timeout = 60
        timeout = max(1, min(timeout, 300))
        self.scope.throttle()

        proc = subprocess.run(
            command, shell=True, capture_output=True, text=True,
            timeout=timeout, cwd=str(PROJECT_ROOT),
        )
        return {
            "ok": proc.returncode == 0,
            "returncode": proc.returncode,
            "stdout": (proc.stdout or "")[:8000],
            "stderr": (proc.stderr or "")[:4000],
        }

    def _run_wolf_module(self, args):
        requested = str(args.get("module") or args.get("label") or "").strip()
        if not requested:
            return {"ok": False, "error": "module is required"}
        key = None
        for label in MODULE_REGISTRY:
            if label.lower() == requested.lower():
                key = label
                break
        if key is None:
            return {"ok": False, "error": f"unknown module '{requested}'",
                    "available": sorted(MODULE_REGISTRY)}

        mod_path, cls_name = MODULE_REGISTRY[key]
        target = str(args.get("target") or self.task["target"])

        try:
            from config import get_config
            from core.result_store import ResultStore
            from core.tool_executor import ToolExecutor

            wolf_config = get_config()
            wolf_config.update({
                "target": target,
                "scan_mode": "quick",
                "verbose": False,
                "tool_fallback": True,
                "allow_brute_force": False,
                "allow_exploitation": False,
                "allow_oast": False,
                "authorized": True,
                "testing_mode": "blackbox",
                "target_info": {"url": target, "reachable": True},
                "scope": {
                    "allowlist": [target] + list(self.task.get("allowed_hosts") or []),
                    "denylist": list(self.task.get("denied_hosts") or []),
                },
            })
            wolf_config["scope_guard"] = _ScopeGuardShim(self.scope)

            executor = ToolExecutor(wolf_config)
            results = ResultStore()
            module = importlib.import_module(mod_path)
            cls = getattr(module, cls_name)
            instance = cls(target, wolf_config, results, executor)
            instance.run()

            recorded = []
            for f in results.get_all_findings():
                if not isinstance(f, dict):
                    continue
                node = self.exp.add_finding(
                    self.intent_id,
                    title=str(f.get("title") or "Finding")[:200],
                    severity=str(f.get("severity") or "info").lower(),
                    description=str(f.get("description") or ""),
                    endpoint=str(f.get("endpoint") or target),
                    remediation=str(f.get("remediation") or ""),
                    owasp=str(f.get("owasp_category") or ""),
                    cvss=f.get("cvss_score"),
                    note=f"module={f.get('module') or key}; tool={f.get('tool_used') or ''}",
                    evidence_quote=str(f.get("evidence") or "")[:1000],
                )
                recorded.append({"id": node["id"], "title": node["title"],
                                 "severity": node["data"]["severity"]})
            return {"ok": True, "module": key, "findings_recorded": len(recorded),
                    "findings": recorded[:25]}
        except Exception as e:
            return {"ok": False, "error": f"{type(e).__name__}: {e}"}

    def _record_asset(self, args):
        kind = str(args.get("kind") or "").strip()
        value = str(args.get("value") or "").strip()
        if not kind or not value:
            return {"ok": False, "error": "kind and value are required"}
        parent_id = args.get("parent_id")
        if parent_id and not self.store.get_asset(parent_id):
            parent_id = None
        asset = self.assets.upsert(
            self.task.get("company", "default"), kind, value, parent_id=parent_id,
            data=args.get("data") if isinstance(args.get("data"), dict) else None)
        self.store.add_anchor(self.intent_id, asset["id"])
        return {"ok": True, "asset": {"id": asset["id"], "kind": asset["kind"],
                                      "value": asset["value"],
                                      "parent_id": asset.get("parent_id")}}

    def _record_fact(self, args):
        title = str(args.get("title") or "").strip()
        if not title:
            return {"ok": False, "error": "title is required"}
        asset_ids = [a for a in (args.get("asset_ids") or []) if self.store.get_asset(a)]
        node = self.exp.add_fact(self.intent_id, title[:200], str(args.get("body") or ""),
                                 asset_ids=asset_ids)
        return {"ok": True, "fact_id": node["id"]}

    def _record_finding(self, args):
        title = str(args.get("title") or "").strip()
        if not title:
            return {"ok": False, "error": "title is required"}
        traffic_id = args.get("traffic_id")
        if traffic_id and not self.store.get_traffic(traffic_id):
            traffic_id = None
        node = self.exp.add_finding(
            self.intent_id,
            title=title[:200],
            severity=str(args.get("severity") or "medium").lower(),
            description=str(args.get("description") or ""),
            endpoint=str(args.get("endpoint") or ""),
            remediation=str(args.get("remediation") or ""),
            owasp=str(args.get("owasp") or ""),
            cvss=args.get("cvss"),
            traffic_id=traffic_id,
            evidence_quote=str(args.get("evidence_quote") or ""),
            note=str(args.get("note") or ""),
        )
        return {"ok": True, "finding_id": node["id"]}

    def _finish_intent(self, args):
        status = str(args.get("status") or "done").lower()
        if status not in ("done", "failed", "skipped"):
            status = "done"
        summary = str(args.get("summary") or "")
        node = self.exp.complete_intent(self.intent_id, status, summary)
        recorded = []
        for ni in (args.get("next_intents") or []):
            if isinstance(ni, dict) and ni.get("title"):
                hint = self.exp.add_hint(
                    self.task["id"], self.intent_id,
                    str(ni["title"])[:200], str(ni.get("description") or ""))
                recorded.append(hint["id"])
        return {"ok": True, "completed": True, "status": status,
                "hints_created": len(recorded),
                "summary": summary}
