#!/usr/bin/env python3
"""
Wolf Hunter - Container & Infrastructure Scanner Module
Docker, Kubernetes, cloud metadata, and exposed service detection.
"""

import requests
from datetime import datetime
from rich.console import Console
from rich.panel import Panel

console = Console()


class ContainerScanner:
    """Scan for container and infrastructure misconfigurations."""

    def __init__(self, target, config, result_store, tool_executor):
        self.target = target
        self.config = config
        self.results = result_store
        self.executor = tool_executor
        self.findings = []
        self.target_info = config.get("target_info", {})
        self.url = self.target_info.get("url", target)
        self.ip = self.target_info.get("ip", "")
        self.session = requests.Session()
        self.session.verify = False
        self.session.headers.update({"User-Agent": "WolfHunter/1.0"})

    def run(self):
        console.print(Panel("[bold cyan]🐳 Running Container & Infrastructure Scan[/]", border_style="cyan"))
        self._detect_docker()
        self._detect_kubernetes()
        self._check_cloud_metadata()
        self._check_exposed_services()
        self.results.add_findings(self.findings)
        console.print(f"  [green]✓ Container scan complete: {len(self.findings)} finding(s)[/]")
        return self.findings

    def _add_finding(self, title, severity, description, evidence="", remediation="", owasp="A05:2021 - Security Misconfiguration", tool="Container Scanner", endpoint="", cvss=0.0, cve=""):
        self.findings.append({
            "title": title, "severity": severity, "description": description,
            "evidence": evidence, "remediation": remediation, "owasp_category": owasp,
            "tool_used": tool, "module": "ContainerScanner", "cvss_score": cvss,
            "cve_id": cve, "endpoint": endpoint or self.url, "timestamp": datetime.now().isoformat(),
        })

    def _detect_docker(self):
        docker_endpoints = [
            (f"http://{self.ip}:2375/version", "Docker API (unencrypted)"),
            (f"http://{self.ip}:2376/version", "Docker API (TLS)"),
            (f"{self.url}/_docker", "Docker endpoint"),
            (f"http://{self.ip}:2375/containers/json", "Docker containers list"),
        ]
        for endpoint, desc in docker_endpoints:
            try:
                resp = self.session.get(endpoint, timeout=5)
                if resp.status_code == 200:
                    self._add_finding(
                        f"Exposed Docker API: {desc}", "critical",
                        f"Docker API is accessible at {endpoint}. Full container control possible.",
                        evidence=f"URL: {endpoint}\nStatus: 200\nResponse: {resp.text[:200]}",
                        remediation="Restrict Docker API access. Use TLS client certificates. Never expose on 0.0.0.0.",
                        cvss=9.8, endpoint=endpoint,
                    )
            except Exception:
                continue

    def _detect_kubernetes(self):
        k8s_endpoints = [
            (f"https://{self.ip}:6443/version", "K8s API Server"),
            (f"https://{self.ip}:10250/pods", "Kubelet API"),
            (f"http://{self.ip}:10255/pods", "Kubelet Read-Only"),
            (f"http://{self.ip}:2379/version", "etcd"),
            (f"{self.url}/api", "K8s API"),
            (f"{self.url}/api/v1", "K8s API v1"),
            (f"{self.url}/healthz", "K8s Health"),
        ]
        for endpoint, desc in k8s_endpoints:
            try:
                resp = self.session.get(endpoint, timeout=5)
                if resp.status_code in (200, 401, 403):
                    severity = "critical" if resp.status_code == 200 else "medium"
                    self._add_finding(
                        f"Kubernetes Endpoint Detected: {desc}", severity,
                        f"Kubernetes {desc} is accessible at {endpoint}.",
                        evidence=f"URL: {endpoint}\nStatus: {resp.status_code}\nResponse: {resp.text[:200]}",
                        remediation="Restrict K8s API access. Use RBAC and network policies.",
                        cvss=9.0 if severity == "critical" else 5.0, endpoint=endpoint,
                    )
            except Exception:
                continue

    def _check_cloud_metadata(self):
        metadata_endpoints = [
            ("http://169.254.169.254/latest/meta-data/", "AWS EC2 Metadata"),
            ("http://169.254.169.254/latest/user-data/", "AWS EC2 User Data"),
            ("http://metadata.google.internal/computeMetadata/v1/", "GCP Metadata"),
            ("http://169.254.169.254/metadata/instance?api-version=2021-02-01", "Azure Metadata"),
        ]
        for endpoint, desc in metadata_endpoints:
            try:
                headers = {"Metadata-Flavor": "Google"} if "google" in endpoint else {}
                resp = self.session.get(endpoint, timeout=3, headers=headers)
                if resp.status_code == 200 and len(resp.text) > 10:
                    self._add_finding(
                        f"Cloud Metadata Accessible: {desc}", "critical",
                        f"Cloud instance metadata is accessible via SSRF at {endpoint}.",
                        evidence=f"URL: {endpoint}\nResponse: {resp.text[:300]}",
                        remediation="Block access to metadata endpoints. Use IMDSv2 (AWS). Implement SSRF protections.",
                        owasp="A10:2021 - Server-Side Request Forgery (SSRF)",
                        cvss=9.5, endpoint=endpoint,
                    )
            except Exception:
                continue

    def _check_exposed_services(self):
        """Check for commonly exposed internal services."""
        if not self.ip:
            return
        services = [
            (6379, "Redis", "critical"), (27017, "MongoDB", "critical"),
            (9200, "Elasticsearch", "critical"), (11211, "Memcached", "critical"),
            (5984, "CouchDB", "high"), (8500, "Consul", "high"),
            (15672, "RabbitMQ Management", "high"), (9090, "Prometheus", "medium"),
            (3000, "Grafana", "medium"), (8080, "HTTP Proxy/Alt", "low"),
        ]
        open_ports = self.results.get_data("open_ports", [])
        open_port_nums = {p["port"] for p in open_ports}

        for port, name, severity in services:
            if port in open_port_nums:
                try:
                    resp = self.session.get(f"http://{self.ip}:{port}/", timeout=5)
                    if resp.status_code in (200, 401):
                        self._add_finding(
                            f"Exposed Service: {name} (port {port})", severity,
                            f"{name} is accessible on port {port}. This service should not be publicly exposed.",
                            evidence=f"Host: {self.ip}:{port}\nStatus: {resp.status_code}",
                            remediation=f"Restrict {name} access to localhost or internal networks only.",
                            cvss={"critical": 9.0, "high": 7.0, "medium": 5.0}.get(severity, 5.0),
                            endpoint=f"{self.ip}:{port}",
                        )
                except Exception:
                    continue
