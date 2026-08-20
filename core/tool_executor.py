#!/usr/bin/env python3
"""
Wolf Hunter - Tool Executor
Safe subprocess wrapper for running Kali Linux security tools.
"""

import subprocess
import shutil
import shlex
import time
import os
import json
import queue
import threading
from datetime import datetime
from rich.console import Console
from rich.live import Live
from rich.text import Text
from rich.markup import escape

console = Console()

# ──────────────────────────────────────────────
# Shared command log — every external command run
# by any ToolExecutor is recorded here so it can be
# surfaced in the final report.
# Each entry: {tool, command, returncode, duration, timestamp}
# ──────────────────────────────────────────────
COMMAND_LOG = []


def get_command_log():
    """Return the shared list of every external command executed this run."""
    return COMMAND_LOG


def _record_command(tool, command, returncode, duration):
    """Append an executed command to the shared COMMAND_LOG (never raises)."""
    try:
        COMMAND_LOG.append({
            "tool": tool,
            "command": command,
            "returncode": returncode,
            "duration": round(duration, 3) if duration is not None else None,
            "timestamp": datetime.now().isoformat(),
        })
    except Exception:
        pass


class ToolExecutor:
    """Execute external security tools safely via subprocess."""

    def __init__(self, config):
        self.config = config
        self.timeout_map = config.get("timeouts", {})
        self.scan_mode = config.get("scan_mode", "standard")
        self.verbose = config.get("verbose", True)

    def _throttle(self):
        """Honor the Scope Guard's global rate limit before launching a command."""
        guard = self.config.get("scope_guard")
        if guard:
            try:
                guard.throttle()
            except Exception:
                pass

    def _log_command(self, cmd_display, tool_name=None):
        """
        ALWAYS print the full command being run in a clearly visible style so
        the user can see every executed command (not dim). When verbose, also
        print a short header line with the tool name and a timestamp.
        """
        if self.verbose:
            ts = datetime.now().strftime("%H:%M:%S")
            label = tool_name if tool_name else "command"
            console.print(f"  [bold white on blue] RUN [/] [bold]{label}[/] [dim]@ {ts}[/]")
        # Visible shell-style command line (bright cyan), shown even when not verbose.
        console.print(f"  [bold cyan]$ {cmd_display}[/]")

    def _format_bytes(self, n):
        """Human-readable byte size for verbose result summaries."""
        try:
            n = int(n)
        except (TypeError, ValueError):
            return "0-B"
        if n < 1024:
            return f"{n}-B"
        if n < 1024 * 1024:
            return f"{n / 1024:.1f}-KB"
        return f"{n / (1024 * 1024):.1f}-MB"

    def _log_result(self, tool_name, returncode, elapsed, stdout):
        """Print a one-line verbose result summary (yellow for non-zero rc)."""
        if not self.verbose:
            return
        try:
            out_len = len(stdout) if isinstance(stdout, str) else len(str(stdout))
        except Exception:
            out_len = 0
        size = self._format_bytes(out_len)
        style = "green" if returncode == 0 else "yellow"
        mark = "✓" if returncode == 0 else "⚠"
        console.print(
            f"  [{style}]{mark} {tool_name} finished (rc={returncode}, {elapsed:.1f}s, {size} output)[/]"
        )

    def _log_output(self, tool_name, stdout, stderr):
        """
        When verbose, print the ACTUAL captured output of a finished command so
        the user can watch results live in EVERY phase without opening report
        files afterwards. Very large outputs are truncated (head + tail) to
        avoid flooding the terminal. All tool output is escaped so stray markup
        characters ('[', ']') can never break the rendering.
        """
        if not self.verbose:
            return

        max_chars = 20000  # cap per stream to keep the terminal readable

        def _emit(label, text, style):
            if text is None:
                return
            text = text if isinstance(text, str) else str(text)
            if not text.strip():
                return
            if len(text) > max_chars:
                half = max_chars // 2
                omitted = len(text) - max_chars
                text = (
                    text[:half]
                    + f"\n... [{omitted} chars truncated — full output is in the report] ...\n"
                    + text[-half:]
                )
            console.print(f"  [bold]{label} ({tool_name}):[/]")
            for line in text.splitlines():
                console.print(f"    [{style}]{escape(line)}[/]")

        _emit("stdout", stdout, "dim")
        _emit("stderr", stderr, "dim yellow")

    def _run_streaming(self, cmd, cmd_display, tool_label, timeout):
        """
        Launch `cmd`, streaming its merged stdout+stderr to the terminal LIVE,
        line-by-line (like a real shell), while enforcing a wall-clock timeout
        without ever blocking the live stream.

        A daemon reader thread pushes lines onto a queue as they arrive; the
        main loop pops them (with a short poll timeout), prints each escaped &
        dimmed when verbose, accumulates them, and checks the deadline. On the
        deadline the process is killed and the run is treated as a timeout.

        Returns (returncode, full_output). Never raises: on unexpected error it
        returns (-3, partial_output) and still records the command.

        Return-code contract:
          - normal exit  -> process return code
          - timed out    -> -2  (TimeoutExpired equivalent)
          - unexpected   -> -3
        """
        lines = []
        start_time = time.time()
        proc = None
        try:
            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,  # merge so ordering matches a real shell
                text=True,
                bufsize=1,
                env=os.environ.copy(),
            )

            line_queue = queue.Queue()

            def _reader():
                try:
                    for raw in proc.stdout:
                        line_queue.put(raw)
                except Exception:
                    pass
                finally:
                    line_queue.put(None)  # sentinel: stream closed

            reader = threading.Thread(target=_reader, daemon=True)
            reader.start()

            timed_out = False
            stream_done = False
            while not stream_done:
                # Deadline check first so we never block past the timeout.
                if time.time() - start_time > timeout:
                    timed_out = True
                    break
                try:
                    raw = line_queue.get(timeout=0.1)
                except queue.Empty:
                    if proc.poll() is not None and line_queue.empty():
                        # Process ended and no buffered lines remain.
                        stream_done = True
                    continue
                if raw is None:  # sentinel — stream closed
                    stream_done = True
                    break
                line = raw.rstrip("\n")
                lines.append(line)
                if self.verbose:
                    console.print(f"    [dim]{escape(line)}[/]")

            if timed_out:
                try:
                    proc.kill()
                except Exception:
                    pass
                # Briefly drain anything already buffered.
                drain_deadline = time.time() + 0.5
                while time.time() < drain_deadline:
                    try:
                        raw = line_queue.get(timeout=0.1)
                    except queue.Empty:
                        break
                    if raw is None:
                        break
                    line = raw.rstrip("\n")
                    lines.append(line)
                    if self.verbose:
                        console.print(f"    [dim]{escape(line)}[/]")
                console.print(f"  [yellow]⚠ {tool_label} timed out after {timeout}s[/]")
                _record_command(tool_label, cmd_display, -2, time.time() - start_time)
                return (-2, "\n".join(lines))

            # Normal completion — reap the real return code.
            try:
                returncode = proc.wait(timeout=10)
            except Exception:
                returncode = proc.returncode if proc.returncode is not None else -3
            return (returncode, "\n".join(lines))

        except FileNotFoundError:
            # Let callers apply their own not-found semantics.
            raise
        except Exception as e:
            if proc is not None:
                try:
                    proc.kill()
                except Exception:
                    pass
            console.print(f"  [red]✗ Error running {tool_label}: {e}[/]")
            _record_command(tool_label, cmd_display, -3, time.time() - start_time)
            return (-3, "\n".join(lines))

    def _fallback_enabled(self):
        """Automatic tool fallback is on by default; disable via config['tool_fallback']=False."""
        return bool(self.config.get("tool_fallback", True))

    def _next_fallback(self, tool_name, args, tried):
        """
        Return (alt_tool, alt_args) for the first *installed* equivalent tool
        that hasn't been tried yet, with a correctly-rebuilt command. Returns
        None if no usable alternative exists.
        """
        if not self._fallback_enabled():
            return None
        try:
            from core.tool_fallback import get_alternatives
            for alt_tool, alt_args in get_alternatives(tool_name, args):
                if alt_tool in tried:
                    continue
                if self.is_available(alt_tool):
                    return (alt_tool, alt_args)
        except Exception:
            pass
        return None

    def get_timeout(self):
        return self.timeout_map.get(self.scan_mode, 300)

    def is_available(self, tool_name):
        """Check if a tool is installed on the system."""
        path = self.config["tools"].get(tool_name)
        if path:
            return True
        return shutil.which(tool_name) is not None

    def get_tool_path(self, tool_name):
        """Get the full path for a tool."""
        path = self.config["tools"].get(tool_name)
        if path:
            return path
        return shutil.which(tool_name)

    def run_tool(self, tool_name, args, timeout=None, parse_json=False, parse_xml=False, _tried=None):
        """
        Run a security tool and capture output.
        Returns (returncode, stdout, stderr).

        If the requested tool is missing (or runs but fails with no output),
        an equivalent tool is automatically tried instead. See core.tool_fallback.
        """
        tried = set(_tried) if _tried else set()
        tried.add(tool_name)

        def _try_alternative(reason):
            fb = self._next_fallback(tool_name, args, tried)
            if not fb:
                return None
            alt_tool, alt_args = fb
            console.print(
                f"  [magenta]↪ {tool_name} {reason} — trying alternative: "
                f"[bold]{alt_tool}[/][/]"
            )
            return self.run_tool(alt_tool, alt_args, timeout=timeout,
                                 parse_json=parse_json, parse_xml=parse_xml, _tried=tried)

        if not self.is_available(tool_name):
            alt = _try_alternative("not available")
            if alt is not None:
                return alt
            console.print(f"  [dim yellow]⚠ {tool_name} not available, skipping...[/]")
            return (-1, "", f"{tool_name} not found")

        tool_path = self.get_tool_path(tool_name)
        if timeout is None:
            timeout = self.get_timeout()

        cmd = [tool_path] + args
        cmd_display = f"{tool_name} {' '.join(args)}".rstrip()
        self._log_command(cmd_display, tool_name)
        self._throttle()

        start_time = time.time()
        try:
            # Stream the merged stdout+stderr LIVE, line-by-line. The helper
            # records the command (incl. timeout/error) and never raises except
            # FileNotFoundError, which we translate below.
            returncode, full_output = self._run_streaming(
                cmd, cmd_display, tool_name, timeout
            )
            elapsed = time.time() - start_time

            # Timeout path (helper already printed the ⚠ line + recorded it).
            if returncode == -2:
                alt = _try_alternative("timed out")
                if alt is not None:
                    return alt
                return (-2, full_output, "")

            # One-line summary AFTER (kept). Output already streamed live, so we
            # deliberately do NOT call _log_output here (that would double-print).
            self._log_result(tool_name, returncode, elapsed, full_output)
            # -3 means the helper already recorded the command on error; only
            # record here for the normal-completion path.
            if returncode != -3:
                _record_command(tool_name, cmd_display, returncode, elapsed)

            # Ran, but failed with no usable output → try an equivalent tool.
            if returncode not in (0, None) and not full_output.strip():
                alt = _try_alternative(f"failed (rc={returncode})")
                if alt is not None:
                    return alt

            stdout = full_output
            if parse_json and full_output.strip():
                try:
                    stdout = json.loads(full_output)
                except json.JSONDecodeError:
                    pass

            # stderr is merged into stdout now; return "" as the 3rd element.
            return (returncode, stdout, "")

        except FileNotFoundError:
            console.print(f"  [red]✗ {tool_name} binary not found[/]")
            _record_command(tool_name, cmd_display, -1, time.time() - start_time)
            return (-1, "", f"{tool_name} not found")

        except Exception as e:
            console.print(f"  [red]✗ Error running {tool_name}: {e}[/]")
            _record_command(tool_name, cmd_display, -3, time.time() - start_time)
            return (-3, "", str(e))

    def run_tool_realtime(self, tool_name, args, timeout=None):
        """
        Run a tool with real-time output streaming to terminal.
        Returns (returncode, full_output).
        """
        if not self.is_available(tool_name):
            console.print(f"  [dim yellow]⚠ {tool_name} not available, skipping...[/]")
            return (-1, "")

        tool_path = self.get_tool_path(tool_name)
        if timeout is None:
            timeout = self.get_timeout() * 2

        cmd = [tool_path] + args
        cmd_display = f"{tool_name} {' '.join(args)}".rstrip()
        self._log_command(cmd_display, tool_name)
        self._throttle()

        full_output = []
        start_time = time.time()
        try:
            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                bufsize=1,
                env=os.environ.copy(),
            )

            for line in proc.stdout:
                line = line.rstrip("\n")
                full_output.append(line)
                console.print(f"    [dim]{line}[/]")
                if time.time() - start_time > timeout:
                    proc.kill()
                    console.print(f"  [yellow]⚠ {tool_name} timed out[/]")
                    break

            proc.wait(timeout=10)
            elapsed = time.time() - start_time
            joined = "\n".join(full_output)
            self._log_result(tool_name, proc.returncode, elapsed, joined)
            _record_command(tool_name, cmd_display, proc.returncode, elapsed)
            return (proc.returncode, joined)

        except Exception as e:
            console.print(f"  [red]✗ Error running {tool_name}: {e}[/]")
            _record_command(tool_name, cmd_display, -3, time.time() - start_time)
            return (-3, "\n".join(full_output))

    def run_command(self, cmd_list, timeout=None):
        """Run an arbitrary command list (not a named tool)."""
        if timeout is None:
            timeout = self.get_timeout()

        cmd_display = " ".join(cmd_list)
        tool_label = cmd_list[0] if cmd_list else "command"
        self._log_command(cmd_display, tool_label)
        self._throttle()

        start_time = time.time()
        try:
            # Stream merged stdout+stderr LIVE, line-by-line, with a wall-clock
            # timeout. The helper records the command (incl. timeout/error).
            returncode, full_output = self._run_streaming(
                cmd_list, cmd_display, tool_label, timeout
            )
            elapsed = time.time() - start_time

            if returncode == -2:
                # Timeout — helper already printed the ⚠ line + recorded it.
                return (-2, full_output, "")

            # One-line summary AFTER (output already streamed live; do NOT call
            # _log_output here to avoid double-printing).
            self._log_result(tool_label, returncode, elapsed, full_output)
            if returncode != -3:
                _record_command(tool_label, cmd_display, returncode, elapsed)

            # stderr merged into stdout; return "" as the 3rd element.
            return (returncode, full_output, "")
        except FileNotFoundError:
            _record_command(tool_label, cmd_display, -1, time.time() - start_time)
            return (-1, "", f"{tool_label} not found")
        except Exception as e:
            _record_command(tool_label, cmd_display, -3, time.time() - start_time)
            return (-3, "", str(e))
