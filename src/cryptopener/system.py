"""Thin wrappers around external commands and filesystem probes.

No shell, no secrets in argv. Filesystem checks live here too so callers
(and tests) have a single place to redirect "what the OS says".
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path
from shutil import which


class CommandError(RuntimeError):
    def __init__(self, cmd: list[str], returncode: int, stderr: bytes = b"") -> None:
        detail = stderr.decode(errors="replace").strip()
        super().__init__(
            f"command {' '.join(cmd)} failed (exit {returncode})"
            + (f": {detail}" if detail else "")
        )
        self.returncode = returncode


def run(
    args: list[str],
    *,
    input: bytes | None = None,
    sudo: bool = False,
    check: bool = True,
) -> subprocess.CompletedProcess[bytes]:
    """Run ``args`` (optionally via sudo), optionally feeding stdin bytes."""
    cmd = (["sudo", *args]) if sudo else args
    # Resolve the program once via PATH so a missing tool fails with a clear
    # error instead of a bare FileNotFoundError from deep inside subprocess.
    program = which(cmd[0])
    if program is None:
        raise CommandError(cmd, 127, f"program not found: {cmd[0]}".encode())
    cmd = [program, *cmd[1:]]
    proc = subprocess.run(cmd, input=input, capture_output=True, check=False)
    if check and proc.returncode != 0:
        raise CommandError(cmd, proc.returncode, proc.stderr)
    return proc


def have(command: str) -> bool:
    return which(command) is not None


def is_mounted(mountpoint: str) -> bool:
    return os.path.ismount(mountpoint)


def exists(path: str) -> bool:
    """True if ``path`` exists (symlinks followed)."""
    return Path(path).exists()


def is_file(path: str) -> bool:
    """True if ``path`` is an existing file (symlinks followed)."""
    return Path(path).is_file()


def findmnt(field: str, mountpoint: str) -> str | None:
    """Return the value of ``field`` for the mount at ``mountpoint`` or None."""
    proc = run(["findmnt", "-n", "-o", field, "-M", mountpoint], check=False)
    if proc.returncode != 0:
        return None
    value = proc.stdout.decode(errors="replace").strip()
    return value or None
