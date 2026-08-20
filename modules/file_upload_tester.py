#!/usr/bin/env python3
"""
Wolf Hunter - File Upload Tester Module
Test file upload functionality for bypasses, path traversal, web shell upload.
"""

import re
import io
import requests
from datetime import datetime
from bs4 import BeautifulSoup
from urllib.parse import urljoin
from rich.console import Console
from rich.panel import Panel

console = Console()


class FileUploadTester:
    """Test file upload for security bypasses and vulnerabilities."""

    def __init__(self, target, config, result_store, tool_executor):
        self.target = target
        self.config = config
        self.results = result_store
        self.executor = tool_executor
        self.findings = []
        self.target_info = config.get("target_info", {})
        self.url = self.target_info.get("url", target)
        self.session = requests.Session()
        self.session.verify = False
        self.session.headers.update({"User-Agent": "WolfHunter/1.0"})

    def run(self):
        console.print(Panel("[bold cyan]📤 Running File Upload Testing[/]", border_style="cyan"))
        upload_forms = self._find_upload_forms()
        if upload_forms:
            self._test_extension_bypass(upload_forms)
            self._test_content_type_bypass(upload_forms)
            self._test_null_byte_bypass(upload_forms)
            self._test_double_extension(upload_forms)
            self._test_oversized_file(upload_forms)
            self._test_svg_xss(upload_forms)
        else:
            console.print("  [dim]No file upload forms found[/]")
        self.results.add_findings(self.findings)
        console.print(f"  [green]✓ File upload testing complete: {len(self.findings)} finding(s)[/]")
        return self.findings

    def _add_finding(self, title, severity, description, evidence="", remediation="", owasp="A04:2021 - Insecure Design", tool="Upload Tester", endpoint="", cvss=0.0, cve=""):
        self.findings.append({
            "title": title, "severity": severity, "description": description,
            "evidence": evidence, "remediation": remediation, "owasp_category": owasp,
            "tool_used": tool, "module": "FileUploadTester", "cvss_score": cvss,
            "cve_id": cve, "endpoint": endpoint or self.url, "timestamp": datetime.now().isoformat(),
        })

    def _find_upload_forms(self):
        """Find all forms with file input fields."""
        upload_forms = []
        urls_to_check = [self.url]
        endpoints = self.results.get_data("endpoints", {})
        for path in endpoints.get("file_uploads", [])[:5]:
            urls_to_check.append(path if path.startswith("http") else self.url + path)
        for path in endpoints.get("all", [])[:20]:
            if any(k in path.lower() for k in ["upload", "file", "attach", "import", "media"]):
                urls_to_check.append(path if path.startswith("http") else self.url + path)

        for u in urls_to_check[:15]:
            try:
                resp = self.session.get(u, timeout=10)
                soup = BeautifulSoup(resp.text, "html.parser")
                for form in soup.find_all("form"):
                    file_inputs = form.find_all("input", {"type": "file"})
                    if file_inputs:
                        action = form.get("action", "")
                        if not action or not action.startswith("http"):
                            action = urljoin(u, action) if action else u
                        inputs = []
                        file_field_name = None
                        for inp in form.find_all(["input", "textarea"]):
                            name = inp.get("name", "")
                            itype = inp.get("type", "text")
                            if name:
                                inputs.append({"name": name, "type": itype, "value": inp.get("value", "")})
                            if itype == "file" and name:
                                file_field_name = name
                        if file_field_name:
                            upload_forms.append({
                                "url": u, "action": action, "file_field": file_field_name,
                                "inputs": inputs, "method": form.get("method", "POST").upper(),
                            })
            except Exception:
                continue

        console.print(f"  [dim]Found {len(upload_forms)} file upload form(s)[/]")
        return upload_forms

    def _upload_test_file(self, form, filename, content, content_type="text/plain"):
        """Helper to upload a test file."""
        try:
            files = {form["file_field"]: (filename, io.BytesIO(content.encode() if isinstance(content, str) else content), content_type)}
            data = {}
            for inp in form["inputs"]:
                if inp["type"] not in ("file", "submit"):
                    data[inp["name"]] = inp.get("value", "test")

            resp = self.session.post(form["action"], files=files, data=data, timeout=15)
            return resp
        except Exception:
            return None

    def _test_extension_bypass(self, forms):
        """Test if dangerous file extensions are blocked."""
        dangerous_extensions = [
            (".php", "PHP script"),
            (".php5", "PHP5 script"),
            (".phtml", "PHP HTML"),
            (".phar", "PHP Archive"),
            (".jsp", "Java Server Page"),
            (".jspx", "JSP XML"),
            (".asp", "ASP script"),
            (".aspx", "ASP.NET"),
            (".py", "Python script"),
            (".pl", "Perl script"),
            (".cgi", "CGI script"),
            (".sh", "Shell script"),
            (".exe", "Executable"),
            (".html", "HTML file"),
            (".htm", "HTM file"),
            (".svg", "SVG with script"),
        ]
        # Safe test content (no actual malicious code)
        test_content = "<!-- WolfHunter Upload Test -->"

        for form in forms[:3]:
            for ext, desc in dangerous_extensions[:8]:
                filename = f"wolfhunter_test{ext}"
                resp = self._upload_test_file(form, filename, test_content)
                if resp and resp.status_code in (200, 201, 302):
                    body = resp.text.lower()
                    # Check for success indicators (upload accepted)
                    if any(k in body for k in ["success", "uploaded", "saved", "complete"]):
                        # Check if the file is actually accessible
                        if not any(k in body for k in ["error", "denied", "rejected", "invalid", "not allowed"]):
                            self._add_finding(
                                f"Dangerous File Extension Accepted: {ext}", "high",
                                f"The upload form accepted a {desc} file ({ext}).",
                                evidence=f"Filename: {filename}\nForm: {form['action']}",
                                remediation="Whitelist allowed file extensions. Block all executable extensions.",
                                cvss=7.5, endpoint=form["action"],
                            )
                            break

    def _test_content_type_bypass(self, forms):
        """Test if content-type validation can be bypassed."""
        for form in forms[:2]:
            # Send PHP content with image content type
            php_content = "<!-- WolfHunter Test -->"
            resp = self._upload_test_file(form, "test.php", php_content, "image/jpeg")
            if resp and resp.status_code in (200, 201, 302):
                body = resp.text.lower()
                if any(k in body for k in ["success", "uploaded"]) and not any(k in body for k in ["error", "invalid"]):
                    self._add_finding(
                        "Content-Type Bypass in File Upload", "high",
                        "File upload accepts .php with image/jpeg content type, indicating only MIME-type checking.",
                        evidence=f"Uploaded test.php with Content-Type: image/jpeg",
                        remediation="Validate file content (magic bytes), not just Content-Type header. Whitelist extensions.",
                        cvss=7.0, endpoint=form["action"],
                    )
                    break

    def _test_null_byte_bypass(self, forms):
        """Test null byte injection in filename."""
        for form in forms[:2]:
            filename = "test.php%00.jpg"
            resp = self._upload_test_file(form, filename, "<!-- test -->", "image/jpeg")
            if resp and resp.status_code in (200, 201, 302):
                body = resp.text.lower()
                if any(k in body for k in ["success", "uploaded"]) and not any(k in body for k in ["error", "invalid"]):
                    self._add_finding(
                        "Null Byte File Upload Bypass", "critical",
                        "Upload accepted filename with null byte, potentially allowing extension bypass.",
                        evidence=f"Filename: {filename}", cvss=8.5, endpoint=form["action"],
                        remediation="Strip null bytes from filenames. Validate after null byte removal.",
                    )
                    break

    def _test_double_extension(self, forms):
        """Test double extension bypass."""
        filenames = ["test.php.jpg", "test.php.png", "test.asp.gif", "test.jsp.png"]
        for form in forms[:2]:
            for filename in filenames:
                resp = self._upload_test_file(form, filename, "<!-- test -->", "image/jpeg")
                if resp and resp.status_code in (200, 201, 302):
                    body = resp.text.lower()
                    if any(k in body for k in ["success", "uploaded"]) and not any(k in body for k in ["error", "invalid"]):
                        self._add_finding(
                            f"Double Extension Accepted: {filename}", "medium",
                            "Upload accepted a double-extension filename that may be executed server-side.",
                            evidence=f"Filename: {filename}", cvss=6.0, endpoint=form["action"],
                            remediation="Check the real extension after removing extra extensions. Use a whitelist approach.",
                        )
                        break

    def _test_oversized_file(self, forms):
        """Test upload size limits."""
        for form in forms[:1]:
            # 10MB test
            large_content = "A" * (10 * 1024 * 1024)
            resp = self._upload_test_file(form, "large_test.txt", large_content)
            if resp and resp.status_code in (200, 201, 302):
                body = resp.text.lower()
                if any(k in body for k in ["success", "uploaded"]):
                    self._add_finding(
                        "No File Size Limit (10MB accepted)", "medium",
                        "Upload accepted a 10MB file without restriction. May enable DoS via storage exhaustion.",
                        evidence="10MB file uploaded successfully",
                        remediation="Implement file size limits appropriate for the application.", cvss=4.0,
                        endpoint=form["action"],
                    )

    def _test_svg_xss(self, forms):
        """Test SVG file upload with embedded XSS."""
        svg_xss = '<?xml version="1.0"?><svg xmlns="http://www.w3.org/2000/svg"><text>WolfHunter Test</text></svg>'
        for form in forms[:2]:
            resp = self._upload_test_file(form, "test.svg", svg_xss, "image/svg+xml")
            if resp and resp.status_code in (200, 201, 302):
                body = resp.text.lower()
                if any(k in body for k in ["success", "uploaded"]):
                    self._add_finding(
                        "SVG File Upload Accepted", "medium",
                        "SVG files are accepted for upload. SVGs can contain JavaScript leading to stored XSS.",
                        evidence="SVG file uploaded successfully",
                        remediation="Sanitize SVG files or block SVG uploads. Serve uploaded files with Content-Disposition: attachment.",
                        owasp="A03:2021 - Injection", cvss=5.5, endpoint=form["action"],
                    )
                    break
