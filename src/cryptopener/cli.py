"""Command line interface for cryptopener."""

from __future__ import annotations

import argparse
import json
import os
import signal
import sys
from pathlib import Path

from . import __version__, system
from .auth import acquire_methods, methods_for
from .config import ConfigError, Manifest, load_manifest, resolve_plan
from .operations import OperationError, mount_entry, unmount_entry
from .secrets import SecretError, SecretStore, disable_core_dumps

DEFAULT_CONFIG_CANDIDATES = ("mounts.yml", "config/mounts.yml")
ENV_CONFIG = "CRIPTOPENER_CONFIG"


def _log(msg: str) -> None:
    print(msg, flush=True)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cryptopener",
        description=(
            "Unlock and mount all encrypted volumes defined in a YAML manifest. "
            "Prompts once per interactive auth method and keeps the password in memory."
        ),
    )
    parser.add_argument(
        "-c",
        "--config",
        metavar="PATH",
        help=(
            f"YAML manifest path (default: ${ENV_CONFIG} or {', '.join(DEFAULT_CONFIG_CANDIDATES)})"
        ),
    )
    parser.add_argument(
        "-e",
        "--entry",
        action="append",
        metavar="NAME",
        help="only process this entry plus its dependencies (repeatable)",
    )
    parser.add_argument(
        "--unmount",
        nargs="?",
        const="all",
        metavar="NAME|all",
        help="unmount instead of mount; optionally for a single entry or 'all'",
    )
    parser.add_argument(
        "--dry-run", action="store_true", help="show what would be done, change nothing"
    )
    parser.add_argument(
        "--validate",
        action="store_true",
        help="validate the manifest against its JSON schema and exit",
    )
    parser.add_argument(
        "--list",
        action="store_true",
        help="list auth methods and entries (mount order) and exit",
    )
    parser.add_argument("--version", action="version", version=f"cryptopener {__version__}")
    return parser


def _resolve_config_path(arg: str | None) -> Path:
    if arg:
        return Path(arg)
    env = os.environ.get(ENV_CONFIG)
    if env:
        return Path(env)
    for candidate in DEFAULT_CONFIG_CANDIDATES:
        path = Path(candidate)
        if path.is_file():
            return path
    raise ConfigError(f"no config file found (pass --config or set ${ENV_CONFIG})")


def main(argv: list[str] | None = None) -> int:
    # Behave like other Unix tools when stdout closes early (e.g. `| head`):
    # die silently via SIGPIPE instead of printing a BrokenPipeError traceback.
    if hasattr(signal, "SIGPIPE"):
        signal.signal(signal.SIGPIPE, signal.SIG_DFL)
    args = build_parser().parse_args(argv)
    disable_core_dumps()
    store = SecretStore()
    try:
        return _run(args, store)
    except ConfigError as exc:
        print(f"config error: {exc}", file=sys.stderr)
        return 2
    except (OperationError, SecretError, system.CommandError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    finally:
        store.wipe()


def _run(args: argparse.Namespace, store: SecretStore) -> int:
    path = _resolve_config_path(args.config)
    manifest = load_manifest(path)

    if args.validate:
        _validate_schema(path)
        _log(
            f"manifest OK: {len(manifest.entries)} entries, "
            f"{len(manifest.auth_methods)} auth methods ({path})"
        )
        return 0

    if args.list:
        _print_inventory(manifest)
        return 0

    if args.unmount is not None and args.entry:
        raise ConfigError("--unmount cannot be combined with --entry (use --unmount NAME)")
    if args.unmount == "all":
        plan = resolve_plan(manifest)
    elif args.unmount:
        plan = resolve_plan(manifest, [args.unmount])
    else:
        plan = resolve_plan(manifest, args.entry)

    _log(f"manifest: {path}")
    _log("plan: " + " -> ".join(entry.name for entry in plan))

    if args.dry_run:
        _log("dry-run: no changes, no passwords requested")
        for entry in reversed(plan) if args.unmount is not None else plan:
            if args.unmount is not None:
                unmount_entry(entry, store, _log, dry_run=True)
            else:
                mount_entry(entry, store, _log, dry_run=True)
        return 0

    if os.geteuid() == 0:
        _log(
            "warning: running as root — gocryptfs will mount as root "
            "(usual setup runs it as a normal user)"
        )

    system.run(["sudo", "-v"], check=False)  # cache sudo credentials once

    methods = methods_for(plan, manifest)
    if methods:
        acquire_methods(store, manifest, plan, _log)

    if args.unmount is not None:
        for entry in reversed(plan):
            unmount_entry(entry, store, _log)
            _log(f"[{entry.name}] unmounted")
    else:
        for entry in plan:
            mount_entry(entry, store, _log)
            _log(f"[{entry.name}] mounted")
    return 0


def _validate_schema(path: Path) -> None:
    """Validate the raw YAML against schema.json (if available)."""
    schema_path = path.parent / "schema.json"
    if not schema_path.is_file():
        _log(f"note: no schema.json next to {path} — internal validation only")
        return
    try:
        import jsonschema
    except ImportError:
        _log("note: package 'jsonschema' not installed — internal validation only")
        return
    import yaml

    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    try:
        jsonschema.validate(instance=data, schema=schema)
    except jsonschema.ValidationError as exc:
        raise ConfigError(f"{path}: schema validation failed: {exc.message}") from exc


def _print_inventory(manifest: Manifest) -> None:
    print("auth methods:")
    for method in manifest.auth_methods.values():
        extra = ""
        if method.type == "keyfile":
            extra = f"  file={method.key_file}"
        elif method.type == "extpass":
            extra = f"  cmd={method.extpass!r}"
        desc = f"  ({method.description})" if method.description else ""
        print(f"  {method.name}: {method.type}{extra}{desc}")
    print("entries (mount order):")
    for entry in resolve_plan(manifest):
        auth = f"  auth={entry.auth}" if entry.auth else ""
        deps = f"  depends-on: {', '.join(entry.depends_on)}" if entry.depends_on else ""
        print(f"  {entry.name}: {entry.type} -> {entry.mount_point}{auth}{deps}")
