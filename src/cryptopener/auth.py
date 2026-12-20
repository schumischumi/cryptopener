"""Acquire secrets for the auth methods referenced by the mount plan."""

from __future__ import annotations

from collections.abc import Callable

from .config import AuthMethod, Entry, Manifest
from .secrets import (
    SecretError,
    SecretStore,
    prompt_password,
    read_keyfile,
    run_extpass,
)

Log = Callable[[str], None]


def methods_for(entries: list[Entry], manifest: Manifest) -> list[AuthMethod]:
    """Unique auth methods referenced by ``entries``, in first-use order."""
    seen: dict[str, AuthMethod] = {}
    for entry in entries:
        if entry.auth is not None:
            method = manifest.auth_methods[entry.auth]
            seen.setdefault(method.name, method)
    return list(seen.values())


def acquire_methods(
    store: SecretStore,
    manifest: Manifest,
    entries: list[Entry],
    log: Log,
) -> None:
    """Ensure every auth method used by ``entries`` has its secret in ``store``.

    Only ``interactive-password`` methods prompt the user, and only once per
    method name — entries sharing a method share the password from memory.
    """
    for method in methods_for(entries, manifest):
        if method.type == "none" or method.name in store:
            continue
        if method.type == "interactive-password":
            log(f"requesting password for auth method '{method.name}'")
            secret = prompt_password(method.name, method.description)
        elif method.type == "keyfile":
            key_file = method.key_file
            if key_file is None:  # pragma: no cover — validated at parse time
                raise SecretError(f"auth method {method.name!r} has no key file")
            log(f"reading key file for auth method '{method.name}'")
            secret = read_keyfile(key_file)
        elif method.type == "extpass":
            extpass = method.extpass
            if extpass is None:  # pragma: no cover — validated at parse time
                raise SecretError(f"auth method {method.name!r} has no extpass command")
            log(f"running extpass program for auth method '{method.name}'")
            secret = run_extpass(extpass)
        else:  # pragma: no cover - validated at parse time
            raise SecretError(f"unsupported auth method type {method.type!r}")
        store.set(method.name, secret)
