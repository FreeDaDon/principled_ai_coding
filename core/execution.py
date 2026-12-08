"""Run a validation/execution command deterministically: argv (no shell), allowlisted env, timeout.

`{python}` in the command expands to the current interpreter, so configs work inside any venv.

The command usually runs code an agent just wrote, so by default it gets `exec_subprocess_env`: no model API
key and a throwaway HOME, no terminal on stdin, and its own process group, so a timeout kills every process it
started. `sandbox="bwrap"` also cuts the network and hides the real home directory and /tmp; the working directory
stays writable except its `.git`, which git later runs from (hooks, fsmonitor), and the interpreter's prefix stays
readable.
"""

from __future__ import annotations

import os
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from .security import exec_subprocess_env
from .types import ExecutionResult, Sandbox

SANDBOX_HOME = "/tmp"  # noqa: S108 - a fresh tmpfs inside the sandbox, not the host /tmp


def _symlink_chain(path: str) -> list[tuple[Path, str]]:
    """(link, its target as stored) for every symlink met while resolving `path`, directory links included."""
    links: list[tuple[Path, str]] = []
    pending, current = list(Path(path).parts[1:]), Path("/")
    for _ in range(256):  # bounds a symlink loop
        if not pending:
            break
        part = pending.pop(0)
        if part in (".", ".."):
            current = current.parent if part == ".." else current
            continue
        candidate = current / part
        if candidate.is_symlink():
            target = os.readlink(candidate)
            links.append((candidate, target))
            pending = list(Path(target).parts[1:] if os.path.isabs(target) else Path(target).parts) + pending
            current = Path("/") if os.path.isabs(target) else current
        else:
            current = candidate
    return links


def bwrap_prefix(cwd: Path) -> list[str]:
    """bubblewrap argv: read-only root, empty home and /tmp, writable cwd but read-only cwd/.git, readable
    interpreter, no network, own pid namespace, and a new session (no TIOCSTI into the operator's terminal)."""
    work = cwd.resolve()
    argv = ["bwrap", "--ro-bind", "/", "/", "--tmpfs", str(Path.home()), "--tmpfs", "/tmp",  # noqa: S108
            "--bind", str(work), str(work)]
    if (work / ".git").exists():
        argv += ["--ro-bind", str(work / ".git"), str(work / ".git")]
    prefixes = list(dict.fromkeys([sys.prefix, sys.base_prefix]))
    for prefix in prefixes:
        argv += ["--ro-bind", prefix, prefix]
    # A uv venv links to a uv-managed Python under the home directory through a version symlink
    # (cpython-3.12-... -> cpython-3.12.11-...): recreate each hidden link so the interpreter still resolves.
    visible = [work, *(Path(p) for p in prefixes)]
    for link, target in _symlink_chain(sys.executable):
        if (link.is_relative_to(Path.home()) or link.is_relative_to("/tmp")) and not any(  # noqa: S108
                link.is_relative_to(v) for v in visible):
            argv += ["--symlink", target, str(link)]
    return argv + ["--dev", "/dev", "--proc", "/proc", "--unshare-net", "--unshare-pid", "--new-session",
                   "--die-with-parent", "--chdir", str(work)]


def run_command(
    command: str, cwd: Path, timeout_s: int = 300, sandbox: Sandbox = "none", env: dict[str, str] | None = None,
) -> ExecutionResult:
    """`env` overrides the agent-code environment; pass it only for commands the operator wrote (e.g. `uv build`)."""
    cmd = command.replace("{python}", shlex.quote(sys.executable))
    argv = shlex.split(cmd)
    started = time.monotonic()
    if sandbox == "bwrap" and not shutil.which("bwrap"):
        return ExecutionResult(command=cmd, exit_code=126, output="sandbox 'bwrap' requested but bwrap is not installed")
    with tempfile.TemporaryDirectory(prefix="pac-home-") as home:
        if env is None:
            env = exec_subprocess_env(SANDBOX_HOME if sandbox == "bwrap" else home)
        if sandbox == "bwrap":
            argv = bwrap_prefix(cwd) + argv
        try:
            proc = subprocess.Popen(argv, cwd=cwd, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                    stderr=subprocess.PIPE, text=True, errors="replace",
                                    start_new_session=True)
        except FileNotFoundError as exc:
            return ExecutionResult(command=cmd, exit_code=127, output=f"command not found: {exc}")
        try:
            stdout, stderr = proc.communicate(timeout=timeout_s)
            code, output = proc.returncode, stdout + stderr
        except subprocess.TimeoutExpired:
            os.killpg(proc.pid, signal.SIGKILL)
            try:  # a process that left the group can still hold the pipes open: never wait on it forever
                stdout, stderr = proc.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                proc.wait()
                stdout, stderr = "", "(output lost: a process outlived the timeout and kept the pipes open)"
            code, output = 124, f"{stdout}{stderr}\nexecution timed out after {timeout_s}s"
    return ExecutionResult(command=cmd, exit_code=code, output=output, duration_s=round(time.monotonic() - started, 2))
