"""In-memory secret handling for cryptopener.

Design goals ("as secure as possible" within pure Python):

* Passwords are read once per auth method and kept only as ``bytearray`` in
  memory for the runtime of the program.
* They are never written to disk, never passed via command lines (subprocess
  stdin pipes only) and never logged.
* Secret bytearrays are zeroed when replaced or when the program exits
  (copies handed out by ``SecretStore.get`` are the caller's responsibility).
* Core dumps are disabled so secret memory cannot end up in a core file.

Note: CPython cannot guarantee zeroing of every intermediate ``str`` object
(e.g. the value returned by ``getpass``); we convert to ``bytearray`` and drop
the ``str`` reference immediately. This is the best achievable in pure Python.
"""

from __future__ import annotations

import getpass
import shlex
import subprocess
from pathlib import Path


class SecretError(Exception):
    """A secret could not be acquired."""


class SecretStore:
    """Holds password material (bytearrays) keyed by auth-method name."""

    def __init__(self) -> None:
        self._secrets: dict[str, bytearray] = {}

    def __contains__(self, name: str) -> bool:
        return name in self._secrets

    def get(self, name: str) -> bytearray:
        """Return a copy of the stored secret.

        Copying keeps callers from corrupting the store by mutating it; note
        that ``wipe()`` therefore does not reach copies already handed out.
        """
        return bytearray(self._secrets[name])

    def set(self, name: str, value: bytearray) -> None:
        old = self._secrets.get(name)
        if old is not None:
            _zero(old)
        self._secrets[name] = value

    def wipe(self) -> None:
        """Zero and drop all stored secrets. Safe to call multiple times."""
        for value in self._secrets.values():
            _zero(value)
        self._secrets.clear()


def _zero(buf: bytearray) -> None:
    buf[:] = bytes(len(buf))


def disable_core_dumps() -> None:
    """Prevent core dumps (best effort, Linux only)."""
    try:
        import resource

        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    except (ImportError, ValueError, OSError):
        pass


def prompt_password(label: str, description: str | None = None) -> bytearray:
    """Prompt once (hidden input) and return the password as bytearray."""
    prompt = f"Password for '{label}'"
    if description:
        prompt += f" ({description})"
    prompt += ": "
    secret_str = getpass.getpass(prompt)
    value = bytearray(secret_str.encode("utf-8"))
    del secret_str  # drop the str reference immediately
    if not value:
        raise SecretError("empty password")
    return value


_KEYFILE_CHUNK = 4096


def read_keyfile(path: str) -> bytearray:
    """Read the first line of a key file as the secret (no trailing newline).

    The file is read in chunks into a ``bytearray`` so the bulk of it can be
    zeroed afterwards; only transient chunk-sized ``bytes`` objects remain
    (CPython cannot zero those deterministically — see module docstring).
    Reading stops at the first newline, so the rest of the file is never read.
    """
    try:
        with Path(path).open("rb") as fh:
            buf = bytearray()
            while True:
                chunk = fh.read(_KEYFILE_CHUNK)
                if not chunk:
                    break
                newline = chunk.find(b"\n")
                if newline != -1:
                    buf += chunk[:newline]
                    break
                buf += chunk
    except OSError as exc:
        raise SecretError(f"cannot read key file {path!r}: {exc}") from exc
    line = bytearray(buf)
    _zero(buf)
    if not line:
        raise SecretError(f"key file {path!r} is empty")
    return line


def run_extpass(command: str) -> bytearray:
    """Run an external program and use its first stdout line as the secret.

    The command is split with shell-like quoting but executed *without* a
    shell, so the secret never appears in a shell command line.
    """
    try:
        parts = shlex.split(command)
    except ValueError as exc:
        raise SecretError(f"invalid extpass command {command!r}: {exc}") from exc
    if not parts:
        raise SecretError("extpass command is empty")
    try:
        proc = subprocess.run(parts, capture_output=True, check=False)
    except OSError as exc:
        raise SecretError(f"cannot run extpass program {parts[0]!r}: {exc}") from exc
    if proc.returncode != 0:
        raise SecretError(f"extpass program {parts[0]!r} exited with {proc.returncode}")
    line = proc.stdout.split(b"\n", 1)[0]
    if not line:
        raise SecretError(f"extpass program {parts[0]!r} produced no password")
    return bytearray(line)
