"""Manifest loading, validation and planning for cryptopener."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

SUPPORTED_VERSION = 1
ENTRY_TYPES = ("luks", "nfs", "gocryptfs")
AUTH_TYPES = ("interactive-password", "keyfile", "extpass", "none")
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")


class ConfigError(Exception):
    """The manifest is invalid or cannot be processed."""


@dataclass(frozen=True)
class AuthMethod:
    name: str
    type: str  # interactive-password | keyfile | extpass | none
    key_file: str | None = None
    extpass: str | None = None
    description: str | None = None


@dataclass(frozen=True)
class Entry:
    """Fields every manifest entry shares.

    Type-specific fields live on the subclasses below. ``_parse_entry`` only
    constructs the subclass matching ``type``, so a parsed entry never carries
    fields belonging to another entry type.
    """

    name: str
    type: str  # luks | nfs | gocryptfs
    mount_point: str
    auth: str | None
    depends_on: tuple[str, ...]


@dataclass(frozen=True)
class LuksEntry(Entry):
    device: str
    mapper: str
    fstype: str | None


@dataclass(frozen=True)
class NfsEntry(Entry):
    source: str
    nfs_options: str | None


@dataclass(frozen=True)
class GocryptfsEntry(Entry):
    cipher_dir: str
    gocryptfs_options: tuple[str, ...]


@dataclass
class Manifest:
    version: int
    auth_methods: dict[str, AuthMethod]
    entries: dict[str, Entry]


def load_manifest(path: str | Path) -> Manifest:
    """Load and validate a YAML manifest."""
    path = Path(path)
    if not path.is_file():
        raise ConfigError(f"config file not found: {path}")
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise ConfigError(f"cannot parse {path}: {exc}") from exc
    return _parse(data, path)


def _parse(data: Any, path: Path) -> Manifest:
    if not isinstance(data, dict):
        raise ConfigError(f"{path}: top level must be a mapping")

    version = data.get("version")
    if version != SUPPORTED_VERSION:
        raise ConfigError(f"{path}: unsupported version {version!r} (expected {SUPPORTED_VERSION})")

    auth_methods: dict[str, AuthMethod] = {}
    raw_auth = data.get("auth-methods") or {}
    if not isinstance(raw_auth, dict):
        raise ConfigError(f"{path}: 'auth-methods' must be a mapping")
    for name, spec in raw_auth.items():
        auth_methods[name] = _parse_auth_method(name, spec, path)

    raw_entries = data.get("entries")
    if not isinstance(raw_entries, list) or not raw_entries:
        raise ConfigError(f"{path}: 'entries' must be a non-empty list")
    entries: dict[str, Entry] = {}
    for item in raw_entries:
        entry = _parse_entry(item, path)
        if entry.name in entries:
            raise ConfigError(f"{path}: duplicate entry name {entry.name!r}")
        entries[entry.name] = entry

    # Cross references.
    for entry in entries.values():
        if entry.auth is not None and entry.auth not in auth_methods:
            raise ConfigError(
                f"{path}: entry {entry.name!r} references unknown auth method {entry.auth!r}"
            )
        for dep in entry.depends_on:
            if dep not in entries:
                raise ConfigError(f"{path}: entry {entry.name!r} depends on unknown entry {dep!r}")

    # Two entries sharing a mount point would collide at runtime.
    first_by_mount: dict[str, str] = {}
    for entry in entries.values():
        if entry.mount_point in first_by_mount:
            raise ConfigError(
                f"{path}: entries {first_by_mount[entry.mount_point]!r} and {entry.name!r} "
                f"share mount point {entry.mount_point!r}"
            )
        first_by_mount[entry.mount_point] = entry.name

    # Entries that need a password must reference a password-providing method.
    for entry in entries.values():
        if entry.type in ("luks", "gocryptfs"):
            if entry.auth is None:
                raise ConfigError(
                    f"{path}: entry {entry.name!r} (type {entry.type}) requires 'auth'"
                )
            if auth_methods[entry.auth].type == "none":
                raise ConfigError(
                    f"{path}: entry {entry.name!r} uses auth method {entry.auth!r} "
                    "of type 'none' — a password is required"
                )

    manifest = Manifest(version=version, auth_methods=auth_methods, entries=entries)
    # Validate references and dependency cycles eagerly, independent of the
    # entries that will actually be selected at runtime.
    resolve_plan(manifest)
    return manifest


def _check_name(name: Any, what: str, path: Path) -> None:
    if not isinstance(name, str) or not NAME_RE.match(name):
        raise ConfigError(
            f"{path}: invalid {what} name {name!r} "
            "(allowed: letters, digits, '.', '_', '-', must not start with '_' or '-')"
        )


def _parse_auth_method(name: str, spec: Any, path: Path) -> AuthMethod:
    if not isinstance(spec, dict):
        raise ConfigError(f"{path}: auth method {name!r} must be a mapping")
    _check_name(name, "auth method", path)
    mtype = spec.get("type")
    if mtype not in AUTH_TYPES:
        raise ConfigError(f"{path}: auth method {name!r}: 'type' must be one of {list(AUTH_TYPES)}")
    key_file = spec.get("key-file")
    extpass = spec.get("extpass")
    description = spec.get("description")
    if mtype == "keyfile" and not key_file:
        raise ConfigError(f"{path}: auth method {name!r}: type 'keyfile' requires 'key-file'")
    if mtype == "extpass" and not extpass:
        raise ConfigError(f"{path}: auth method {name!r}: type 'extpass' requires 'extpass'")
    return AuthMethod(
        name=name, type=mtype, key_file=key_file, extpass=extpass, description=description
    )


def _parse_entry(item: Any, path: Path) -> Entry:
    if not isinstance(item, dict):
        raise ConfigError(f"{path}: each entry must be a mapping")
    name = item.get("name")
    _check_name(name, "entry", path)
    etype = item.get("type")
    if etype not in ENTRY_TYPES:
        raise ConfigError(f"{path}: entry {name!r}: 'type' must be one of {list(ENTRY_TYPES)}")
    mount_point = item.get("mount-point")
    if not isinstance(mount_point, str) or not mount_point:
        raise ConfigError(f"{path}: entry {name!r}: 'mount-point' is required")

    device = item.get("device")
    mapper = item.get("mapper")
    source = item.get("source")
    cipher_dir = item.get("cipher-dir")
    fstype = item.get("fstype")
    nfs_options = item.get("nfs-options")
    gocryptfs_options = item.get("gocryptfs-options")
    auth = item.get("auth")
    depends_on = item.get("depends-on")

    if gocryptfs_options is None:
        gocryptfs_options = []
    if depends_on is None:
        depends_on = []
    if not isinstance(gocryptfs_options, list) or not all(
        isinstance(o, str) for o in gocryptfs_options
    ):
        raise ConfigError(f"{path}: entry {name!r}: 'gocryptfs-options' must be a list of strings")
    if not isinstance(depends_on, list) or not all(isinstance(d, str) for d in depends_on):
        raise ConfigError(f"{path}: entry {name!r}: 'depends-on' must be a list of strings")

    common = {
        "name": name,
        "type": etype,
        "mount_point": mount_point,
        "auth": auth,
        "depends_on": tuple(depends_on),
    }
    if etype == "luks":
        if not device or not mapper:
            raise ConfigError(f"{path}: entry {name!r} (luks) requires 'device' and 'mapper'")
        return LuksEntry(**common, device=device, mapper=mapper, fstype=fstype)
    if etype == "nfs":
        if not source:
            raise ConfigError(f"{path}: entry {name!r} (nfs) requires 'source'")
        return NfsEntry(**common, source=source, nfs_options=nfs_options)
    if not cipher_dir:
        raise ConfigError(f"{path}: entry {name!r} (gocryptfs) requires 'cipher-dir'")
    return GocryptfsEntry(
        **common, cipher_dir=cipher_dir, gocryptfs_options=tuple(gocryptfs_options)
    )


def resolve_plan(manifest: Manifest, selected: list[str] | None = None) -> list[Entry]:
    """Return entries in mount order (dependencies first).

    ``selected`` is ``None`` for all entries, otherwise only the named entries
    plus everything they transitively depend on. Raises ``ConfigError`` on
    unknown names or dependency cycles.
    """
    targets = list(manifest.entries) if selected is None else selected
    for name in targets:
        if name not in manifest.entries:
            raise ConfigError(f"unknown entry name: {name!r}")

    ordered: list[str] = []
    state: dict[str, int] = {}  # 0 = visiting, 1 = done; absent = not visited

    def visit(name: str, chain: tuple[str, ...]) -> None:
        st = state.get(name)
        if st == 1:
            return
        if st == 0:
            raise ConfigError("dependency cycle detected: " + " -> ".join((*chain, name)))
        state[name] = 0
        for dep in manifest.entries[name].depends_on:
            visit(dep, (*chain, name))
        state[name] = 1
        ordered.append(name)

    for name in targets:
        visit(name, ())

    return [manifest.entries[n] for n in ordered]
