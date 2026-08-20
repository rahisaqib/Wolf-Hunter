#!/usr/bin/env python3
"""
Wolf Hunter - Scan Orchestrator
The brain that manages the entire automated scan pipeline from recon to report.
Integrates all scanner modules + the Advanced Correlation & Chain Engine.
"""

import time
import traceback
from datetime import datetime, timedelta
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from banner import show_phase_banner, show_scan_summary
from core.scan_planner import build_plan

console = Console()


class ScanOrchestrator:
    """Orchestrate the complete scan pipeline with reasoning engine."""

    def __init__(self, target, config, result_store, tool_executor):
        self.target = target
        self.config = config
        self.results = result_store
        self.executor = tool_executor
        self.scan_start = None
        self.reasoning_engine = None
        self.dashboard = None
        self.plan = {"skipped": {}}

    def run_full_scan(self):
        """Execute the complete automated scan pipeline."""
        self.scan_start = time.time()
        self.results.scan_start = datetime.now()

        self._display_scan_plan()

        # ─── Adaptive planning: pick tests based on what the target actually is ───
        try:
            self.plan = build_plan(self.config.get("target_info", {}), self.config)
            self.results.add_data("scan_plan", self.plan)
            self._display_target_profile(self.plan)
        except Exception as e:
            console.print(f"  [yellow]⚠ Adaptive planner unavailable ({e}); running all modules.[/]")
            self.plan = {"skipped": {}}

        # ─── Live TUI dashboard (Phase 5) ───
        try:
            from core.tui.dashboard import ScanDashboard
            self.dashboard = ScanDashboard(self.target, self.config, self.results)
            self.dashboard.start()
        except Exception as e:
            console.print(f"  [yellow]⚠ Dashboard unavailable: {e}[/]")
            self.dashboard = None

        # ─── Phase 1: Reconnaissance ───
        self._run_phase(1, "Reconnaissance", "Information gathering, DNS, subdomains, headers, SSL, WAF", [
            ("Reconnaissance",        "modules.recon",               "ReconModule"),
            ("Tech Detection",        "modules.tech_detection",      "TechDetection"),
            ("Port Scanning",         "modules.port_scanner",        "PortScanner"),
            ("Endpoint Discovery",    "modules.endpoint_discovery",  "EndpointDiscovery"),
            ("Deep Crawl & API Discovery", "modules.deep_crawler",   "DeepCrawler"),
            ("Subdomain Takeover",    "modules.subdomain_takeover",  "SubdomainTakeover"),
        ])

        # ─── Phase 2: SSL & CMS ───
        self._run_phase(2, "SSL & CMS Analysis", "SSL/TLS testing, CMS detection, deep scanning", [
            ("SSL/TLS Testing",       "modules.ssl_tester",          "SSLTester"),
            ("CMS Scanner",           "modules.cms_scanner",         "CMSScanner"),
        ])

        # ─── Phase 3: Static Analysis ───
        self._run_phase(3, "Static Analysis", "SAST, Software Composition Analysis", [
            ("SAST Analysis",         "modules.sast_analyzer",       "SASTAnalyzer"),
            ("SCA Analysis",          "modules.sca_analyzer",        "SCAAnalyzer"),
        ])

        # ─── Phase 4: Dynamic Analysis ───
        self._run_phase(4, "Dynamic Analysis", "DAST, IAST, API Security, CSRF testing", [
            ("DAST Analysis",         "modules.dast_analyzer",       "DASTAnalyzer"),
            ("IAST Analysis",         "modules.iast_analyzer",       "IASTAnalyzer"),
            ("API Testing",           "modules.api_tester",          "APITester"),
            ("CSRF Testing",          "modules.csrf_tester",         "CSRFTester"),
        ])

        # ─── Phase 5: Vulnerability Scanning ───
        self._run_phase(5, "Vulnerability Scanning", "Nikto, Nuclei, configuration audit, log analysis", [
            ("Vulnerability Scan",    "modules.vuln_scanner",        "VulnScanner"),
            ("Config Audit",          "modules.config_auditor",      "ConfigAuditor"),
            ("Log Analysis",          "modules.log_analyzer",        "LogAnalyzer"),
        ])

        # ─── Phase 6: Injection & Fuzzing ───
        self._run_phase(6, "Injection & Fuzzing", "SQLi, XSS, advanced injection, fuzzing", [
            ("SQLi Testing",          "modules.sqli_tester",         "SQLiTester"),
            ("XSS Testing",           "modules.xss_tester",          "XSSTester"),
            ("Advanced Injection",    "modules.advanced_injection",  "AdvancedInjection"),
            ("Fuzz Testing",          "modules.fuzzer",              "Fuzzer"),
            ("OAST Blind Testing",    "modules.oast_tester",         "OASTTester"),
        ])

        # ─── Phase 7: Auth & Upload ───
        self._run_phase(7, "Authentication & Upload", "Auth testing, multi-role access control, JWT/OAuth token attacks, file upload, session security", [
            ("Auth Testing",          "modules.auth_tester",         "AuthTester"),
            ("Access Control",        "modules.access_control_tester", "AccessControlTester"),
            ("JWT/OAuth Testing",     "modules.jwt_tester",          "JWTTester"),
            ("File Upload Testing",   "modules.file_upload_tester",  "FileUploadTester"),
        ])

        # ─── Phase 8: Offensive Testing ───
        # NOTE: Exploitation now runs AFTER the chain engine (see run_full_scan),
        # so it can be driven by the detected attack chains instead of firing blind.
        self._run_phase(8, "Offensive Testing", "Brute force (exploitation is chain-driven, runs later)", [
            ("Brute Force",           "modules.brute_forcer",        "BruteForcer"),
        ])

        # ─── Phase 9: Infrastructure & Network ───
        self._run_phase(9, "Infrastructure & Network", "Container, network services, SMB, SNMP, FTP, SSH", [
            ("Container Scan",        "modules.container_scanner",   "ContainerScanner"),
            ("Network Services",      "modules.network_scanner",     "NetworkScanner"),
        ])

        # ─── Phase 10: Analysis & Modeling ───
        self._run_phase(10, "Analysis & Modeling", "Business logic, OWASP mapping, threat modeling", [
            ("Business Logic",        "modules.business_logic",      "BusinessLogicTester"),
            ("OWASP Checker",         "modules.owasp_checker",       "OWASPChecker"),
            ("Threat Modeling",        "modules.threat_modeler",     "ThreatModeler"),
        ])

        # ─── Deduplication ───
        self.results.deduplicate()

        # ─── Record the log of every external command run this scan ───
        try:
            from core.tool_executor import get_command_log
            command_log = get_command_log()
            self.results.add_data("command_log", command_log)
        except Exception as e:
            command_log = []
            console.print(f"  [yellow]⚠ Could not record command log: {e}[/]")

        # ─── Record the HTTP request/response transcript (Phase 5) ───
        try:
            from core.transcript import get_transcript
            self.results.add_data("http_transcript", list(get_transcript()))
        except Exception as e:
            console.print(f"  [yellow]⚠ Could not record HTTP transcript: {e}[/]")

        # ─── Record the Scope Guard / safety-profile summary (Phase 6) ───
        try:
            guard = self.config.get("scope_guard")
            if guard:
                self.results.add_data("safety_summary", guard.summary())
        except Exception as e:
            console.print(f"  [yellow]⚠ Could not record safety summary: {e}[/]")

        # ─── Phase 11: Advanced Correlation & Attack Chain Engine ───
        console.print()
        show_phase_banner("★", "Attack-Chain Intelligence Engine",
                          "Knowledge graph, correlation, chain detection, hypothesis generation, risk calculation")
        reasoning_results = self._run_reasoning_engine()

        # ─── Phase 11.5: Chain-Driven Exploitation ───
        # Now that causal attack chains exist, walk each one step-by-step against
        # the target (permission-gated, non-destructive).
        console.print()
        show_phase_banner("💀", "Chain-Driven Exploitation",
                          "Walking each detected attack chain step-by-step against the target")
        try:
            from core.chain_engine.chain_exploiter import ChainExploiter
            chains = getattr(self, "_last_chains", [])
            exploiter = ChainExploiter(self.target, self.config, self.results, self.executor)
            exec_results = exploiter.run(chains)
            self.results.add_data("chain_exploitation", exec_results)
        except Exception as e:
            console.print(f"  [red]✗ Chain-driven exploitation error: {e}[/]")
            traceback.print_exc()

        # ─── Phase 12: Report Generation ───
        console.print()
        show_phase_banner(12, "Report Generation", "Terminal report (HTML off by default)")

        # ALWAYS render the rich terminal report — this is the primary output.
        try:
            from reporting.terminal_reporter import TerminalReporter
            TerminalReporter(self.config, self.results).render()
        except Exception as e:
            console.print(f"  [red]✗ Terminal report error: {e}[/]")
            traceback.print_exc()

        # Only generate the HTML report file when explicitly opted in.
        if self.config.get("html_report"):
            try:
                from reporting.report_generator import ReportGenerator
                reporter = ReportGenerator(self.config, self.results)
                report_path = reporter.generate()
                self.results.add_data("report_path", report_path)
            except Exception as e:
                console.print(f"  [red]✗ HTML report generation error: {e}[/]")
                traceback.print_exc()

        # ─── Final Summary ───
        if self.dashboard:
            self.dashboard.stop()
        elapsed = time.time() - self.scan_start
        stats = self.results.get_statistics()
        stats["scan_duration"] = str(timedelta(seconds=int(elapsed)))

        # Add reasoning engine stats
        if reasoning_results:
            stats["chains_confirmed"] = reasoning_results.get("chains_confirmed", 0)
            stats["chains_invalidated"] = reasoning_results.get("chains_invalidated", 0)
            stats["trust_crossings"] = reasoning_results.get("trust_crossings", 0)
            stats["max_privilege"] = reasoning_results.get("max_privilege", "unauthenticated")
            stats["hypotheses_generated"] = reasoning_results.get("hypotheses_generated", 0)
            stats["graph_nodes"] = reasoning_results.get("graph_nodes", 0)
            stats["graph_edges"] = reasoning_results.get("graph_edges", 0)

        console.print()
        console.print(Panel(
            f"[bold green]Scan completed in {stats['scan_duration']}[/]",
            title="[bold]✓ Wolf Hunter Scan Complete[/]",
            border_style="green",
        ))

        # Visible tally of every external command executed during the scan.
        try:
            cmd_count = len(self.results.get_data("command_log", []) or [])
        except Exception:
            cmd_count = 0
        console.print(f"  [bold cyan]⚙ Executed {cmd_count} external commands this scan[/]")

        show_scan_summary(stats)

        # Only surface an HTML report path when one was actually generated (opt-in).
        if self.config.get("html_report"):
            report_path = self.results.get_data("report_path", "")
            if report_path:
                console.print(f"  [bold green]📄 Full Report:[/] [underline]{report_path}[/]\n")

        # Save JSON results
        json_path = self.config.get("output_dir", ".") + "/results.json"
        self.results.save_to_json(json_path)

        return stats

    def _run_reasoning_engine(self):
        """Initialize and run the Advanced Correlation & Chain Engine."""
        try:
            from core.attack_graph.knowledge_graph import VulnKnowledgeGraph
            from core.attack_graph.trust_boundary import TrustBoundaryAnalyzer
            from core.attack_graph.asset_mapper import AssetMapper
            from core.correlation.finding_normalizer import FindingNormalizer
            from core.correlation.finding_correlator import FindingCorrelator
            from core.correlation.deduplicator import IntelligentDeduplicator
            from core.chain_engine.chain_detector import ChainDetector
            from core.chain_engine.chain_scorer import ChainScorer
            from core.chain_engine.chain_validator import ChainValidator
            from core.reasoning.hypothesis_engine import HypothesisEngine
            from core.reasoning.privilege_tracker import PrivilegeTracker
            from core.reasoning.next_test_selector import NextTestSelector
            from core.reasoning.reasoning_loop import ReasoningLoop
            from core.evidence.false_positive_engine import FalsePositiveEngine
            from core.risk_engine.risk_calculator import RiskCalculator

            # ── Step 0: Normalize all findings ──
            console.print("  [cyan]Normalizing findings...[/]")
            normalizer = FindingNormalizer()
            raw_findings = self.results.get_all_findings()
            normalized = normalizer.normalize_batch(raw_findings)
            console.print(f"  [green]✓ Normalized {normalizer.normalized_count} findings[/]")

            # ── Step 1: Build Knowledge Graph ──
            console.print("  [cyan]Building vulnerability knowledge graph...[/]")
            kg = VulnKnowledgeGraph()
            for finding in normalized:
                kg.add_finding(finding)
            console.print(f"  [green]✓ Knowledge graph: {len(kg.nodes)} nodes[/]")

            # ── Step 2: Build Asset Map ──
            console.print("  [cyan]Building asset map...[/]")
            asset_mapper = AssetMapper()
            asset_mapper.map_all(kg)
            asset_mapper.display_asset_summary()

            # ── Step 3: Initialize engine components ──
            trust_analyzer = TrustBoundaryAnalyzer()
            privilege_tracker = PrivilegeTracker()
            correlator = FindingCorrelator(kg)
            deduplicator = IntelligentDeduplicator(kg)
            chain_detector = ChainDetector(kg, trust_analyzer, privilege_tracker)
            chain_scorer = ChainScorer(trust_analyzer)
            chain_validator = ChainValidator(kg)
            hypothesis_engine = HypothesisEngine(kg)
            fp_engine = FalsePositiveEngine(kg)

            # ── Step 4: Run false positive checks ──
            console.print("  [cyan]Running false positive checks...[/]")
            suspected_fps = fp_engine.check_all_findings()

            # ── Step 5: Initialize and run Reasoning Loop ──
            reasoning_loop = ReasoningLoop(
                kg, correlator, deduplicator,
                chain_detector, chain_scorer, chain_validator,
                hypothesis_engine, privilege_tracker, trust_analyzer,
            )
            cycle_results = reasoning_loop.run_cycle()

            # ── Step 6: Calculate overall risk ──
            risk_calc = RiskCalculator()
            all_chains = cycle_results.get("all_chains", [])
            # Expose the detected chains so the chain-driven exploiter can walk them.
            self._last_chains = all_chains
            overall_risk = risk_calc.calculate_overall_risk(kg, all_chains, trust_analyzer)
            console.print(f"  [bold]Overall Risk Score:[/] [{_risk_color(overall_risk)}]{overall_risk}/100 ({risk_calc.get_risk_rating()})[/]")

            # ── Step 7: Next test recommendations ──
            console.print("  [cyan]Selecting recommended next tests...[/]")
            test_selector = NextTestSelector(kg, self.config)
            next_tests = test_selector.select_next_tests(5)
            if next_tests:
                test_selector.display_candidates(next_tests)

            # ── Store all results for report ──
            final_results = reasoning_loop.get_final_results()
            self.results.add_data("knowledge_graph", kg.to_dict())
            self.results.add_data("attack_chains", [c.to_dict() for c in all_chains if c.status != "INVALIDATED"])
            self.results.add_data("confirmed_chains", final_results["confirmed_chains"])
            self.results.add_data("invalidated_chains", final_results["invalidated_chains"])
            self.results.add_data("privilege_summary", final_results["privilege_summary"])
            self.results.add_data("trust_summary", final_results["trust_summary"])
            self.results.add_data("hypothesis_summary", final_results["hypothesis_summary"])
            self.results.add_data("risk_summary", risk_calc.get_summary())
            self.results.add_data("overall_risk", overall_risk)
            self.results.add_data("risk_rating", risk_calc.get_risk_rating())
            self.results.add_data("asset_summary", asset_mapper.get_summary())
            self.results.add_data("suspected_false_positives", suspected_fps)
            self.results.add_data("recommended_next_tests", next_tests)

            # Add confirmed chain findings
            for chain in all_chains:
                if chain.status in ("CONFIRMED", "VALIDATED", "REPORTED"):
                    self.results.add_finding({
                        "title": f"Attack Chain: {chain.title}",
                        "severity": chain.severity,
                        "description": chain.attack_narrative,
                        "evidence": f"Chain ID: {chain.chain_id}\nSteps: {len(chain.steps)}\n"
                                      f"Confidence: {chain.confidence:.0%}\n"
                                      f"Status: {chain.status}\n\n"
                                      f"Scoring:\n{chain.scoring.get('explanation', '')}",
                        "remediation": f"Root Cause: {chain.root_cause}\n"
                                        f"Address each vulnerability in the chain to break the attack path.",
                        "owasp_category": "",
                        "tool_used": "ChainEngine",
                        "module": "AttackChainEngine",
                        "cvss_score": chain.scoring.get("overall_risk", 0) / 10.0,
                        "cve_id": "",
                        "endpoint": self.target,
                        "timestamp": datetime.now().isoformat(),
                    })

            # Display top hypotheses
            top_hypos = hypothesis_engine.get_top_hypotheses(5)
            if top_hypos:
                hypothesis_engine.display_hypotheses(top_hypos)

            return cycle_results

        except Exception as e:
            console.print(f"  [red]✗ Reasoning engine error: {e}[/]")
            traceback.print_exc()

            # Fallback to old chain analyzer
            console.print("  [yellow]Falling back to legacy chain analyzer...[/]")
            try:
                from core.vuln_chain import VulnChainAnalyzer
                chain_analyzer = VulnChainAnalyzer()
                chains = chain_analyzer.analyze_chains(self.results.get_all_findings())
                self.results.add_data("vuln_chains", chains)
                for chain in chains:
                    self.results.add_finding({
                        "title": f"Attack Chain: {chain['title']}",
                        "severity": chain["combined_severity"],
                        "description": chain["attack_narrative"],
                        "evidence": " → ".join([s.get("title", "") for s in chain["steps"]]),
                        "remediation": "Address each vulnerability in the chain.",
                        "owasp_category": "", "tool_used": "VulnChainAnalyzer",
                        "module": "VulnChainAnalyzer",
                        "cvss_score": chain["combined_cvss"],
                        "cve_id": "", "endpoint": self.target,
                        "timestamp": datetime.now().isoformat(),
                    })
            except Exception as e2:
                console.print(f"  [red]✗ Legacy chain analysis also failed: {e2}[/]")

            return {}

    def _run_phase(self, phase_num, phase_name, description, modules):
        """Run a scanning phase with multiple modules."""
        show_phase_banner(phase_num, phase_name, description)

        if self.dashboard:
            self.dashboard.start_phase(phase_num, phase_name, len(modules))

        total = len(modules)
        skipped_plan = (self.plan or {}).get("skipped", {})
        for idx, (module_label, module_path, class_name) in enumerate(modules, start=1):
            # Adaptive planner: skip modules that don't apply to this target.
            if module_label in skipped_plan:
                console.print(
                    f"  [dim]⏭ [Phase {phase_num}] Step {idx}/{total}: "
                    f"Skipping {module_label} — {skipped_plan[module_label]}[/]"
                )
                if self.dashboard:
                    try:
                        self.dashboard.start_module(module_label)
                        self.dashboard.finish_module(module_label)
                    except Exception:
                        pass
                continue

            # Visible step-by-step trace: what is starting right now.
            console.print(
                f"  [bold cyan]▶ [Phase {phase_num}] Step {idx}/{total}: "
                f"Running {module_label}...[/]"
            )
            if self.dashboard:
                self.dashboard.start_module(module_label)
            module_start = time.time()
            findings_before = len(self.results.get_all_findings())
            try:
                mod = __import__(module_path, fromlist=[class_name])
                cls = getattr(mod, class_name)
                instance = cls(self.target, self.config, self.results, self.executor)
                findings = instance.run()
                self.results.modules_run.append(module_label)

                # Visible per-module completion trace.
                new_findings = len(self.results.get_all_findings()) - findings_before
                elapsed = time.time() - module_start
                console.print(
                    f"  [bold green]✔ {module_label} done "
                    f"({new_findings} findings, {elapsed:.1f}s)[/]"
                )

                stats = self.results.get_statistics()
                self._show_running_tally(stats)

            except ImportError as e:
                console.print(f"  [yellow]⚠ Could not load {module_label}: {e}[/]")
            except Exception as e:
                console.print(f"  [red]✗ Error in {module_label}: {e}[/]")
                if self.config.get("scan_mode") == "deep":
                    traceback.print_exc()
            finally:
                if self.dashboard:
                    self.dashboard.finish_module(module_label)

        if self.dashboard:
            self.dashboard.finish_phase(phase_num)

    def _show_running_tally(self, stats):
        c = stats.get("by_severity", {})
        parts = []
        if c.get("critical", 0):
            parts.append(f"[bold red]{c['critical']} Critical[/]")
        if c.get("high", 0):
            parts.append(f"[red]{c['high']} High[/]")
        if c.get("medium", 0):
            parts.append(f"[yellow]{c['medium']} Medium[/]")
        if c.get("low", 0):
            parts.append(f"[blue]{c['low']} Low[/]")
        if c.get("info", 0):
            parts.append(f"[dim]{c['info']} Info[/]")
        if parts:
            console.print(f"  📊 Running total: {' | '.join(parts)}")

    def _display_target_profile(self, plan):
        """Show what kind of target this is and how the plan was adapted to it."""
        profile = (plan or {}).get("profile", {}) or {}
        ptype = profile.get("type", "Unknown")
        summary = profile.get("summary", "")
        signals = profile.get("signals", []) or []
        skipped = (plan or {}).get("skipped", {}) or {}
        focus = (plan or {}).get("focus", []) or []

        lines = [f"[bold]Detected target type:[/] [bold cyan]{ptype}[/]"]
        if summary:
            lines.append(f"[dim]{summary}[/]")
        if signals:
            lines.append("")
            lines.append("[bold]Signals:[/] " + "; ".join(str(s) for s in signals))
        if focus:
            lines.append("")
            lines.append("[bold]Testing focus:[/]")
            for f in focus:
                lines.append(f"  [green]•[/] {f}")
        if not plan.get("adaptive", False):
            lines.append("")
            lines.append("[dim]Adaptive planning off — every module will run.[/]")
        elif skipped:
            lines.append("")
            lines.append(f"[bold]Skipping {len(skipped)} module(s) that don't apply:[/]")
            for label, reason in skipped.items():
                lines.append(f"  [yellow]⏭ {label}[/] [dim]— {reason}[/]")

        console.print(Panel(
            "\n".join(lines),
            title="[bold cyan]🧭 Adaptive Scan Plan — Target Profile[/]",
            border_style="cyan",
        ))
        console.print()

    def _display_scan_plan(self):
        table = Table(title="🐺 Wolf Hunter Scan Plan", show_lines=True, border_style="cyan")
        table.add_column("Phase", style="bold cyan", justify="center", min_width=6)
        table.add_column("Name", style="bold", min_width=25)
        table.add_column("Modules", min_width=50)
        table.add_column("Status", justify="center")

        phases = [
            ("1",  "Reconnaissance",       "Recon, Tech, Ports, Endpoints, Subdomain Takeover"),
            ("2",  "SSL & CMS",            "SSL/TLS, CMS Scanner (wpscan, joomscan, droopescan)"),
            ("3",  "Static Analysis",       "SAST, SCA"),
            ("4",  "Dynamic Analysis",      "DAST, IAST, API, CSRF"),
            ("5",  "Vuln Scanning",         "Nikto, Nuclei, Config Audit, Log Analysis"),
            ("6",  "Injection & Fuzzing",   "SQLi, XSS, XXE, NoSQL, SSTI, Fuzzing"),
            ("7",  "Auth & Upload",         "Auth Testing, JWT, Session, File Upload"),
            ("8",  "Offensive Testing",     f"Brute Force {'✓' if self.config.get('allow_brute_force') else '✗'}, Exploitation {'✓' if self.config.get('allow_exploitation') else '✗'}"),
            ("9",  "Infrastructure",        "Container, Network (SMB, SNMP, FTP, SSH, RDP)"),
            ("10", "Analysis & Modeling",   "Business Logic, OWASP, Threat Model"),
            ("★",  "Chain Intelligence",    "Knowledge Graph, Correlation, Chains, Hypotheses"),
            ("12", "Reporting",             "HTML + JSON + Attack Chain Graph"),
        ]
        for num, name, modules in phases:
            table.add_row(num, name, modules, "[cyan]Pending[/]")
        console.print(table)
        console.print()


def _risk_color(risk):
    if risk >= 80:
        return "bold red"
    elif risk >= 60:
        return "red"
    elif risk >= 40:
        return "yellow"
    elif risk >= 20:
        return "blue"
    return "green"
