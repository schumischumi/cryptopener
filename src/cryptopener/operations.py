"""Mount/unmount operations per entry type.

Privileged operations (cryptsetup, mount, umount, install) run via sudo;
gocryptfs runs as the invoking user (FUSE + allow_other, needs
``user_allow_other`` in /etc/fuse.conf). Passwords are fed to subprocesses
via stdin pipes only — never via command lines.
"""

from __future__ import annotations

import os
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from . import system
from .config import Entry
from .secrets import SecretStore

Log = Callable[[str], None]

DEFAULT_GOCRYPTFS_OPTIONS = ("-allow_other",)


class OperationError(RuntimeError):
    """A mount/unmount operation failed."""


@dataclass(frozen=True)
class _Operation:
    """Everything a handler needs: the entry, cached secrets, logging, mode."""

    entry: Entry
    store: SecretStore
    log: Log
    dry_run: bool = False


def mount_entry(entry: Entry, store: SecretStore, log: Log, *, dry_run: bool = False) -> None:
    _MOUNT_HANDLERS[entry.type](_Operation(entry, store, log, dry_run))


def unmount_entry(entry: Entry, store: SecretStore, log: Log, *, dry_run: bool = False) -> None:
    _UNMOUNT_HANDLERS[entry.type](_Operation(entry, store, log, dry_run))


# ---------------------------------------------------------------- helpers --


def _password(op: _Operation) -> bytearray:
    entry = op.entry
    if entry.auth is None:
        raise OperationError(f"entry {entry.name!r} has no auth method")
    try:
        return op.store.get(entry.auth)
    except KeyError:
        raise OperationError(
            f"no secret cached for auth method {entry.auth!r} (internal error)"
        ) from None


def _ensure_dir(mount_point: str, *, as_user: bool = False) -> None:
    """Create the mount point if missing; optionally own it by the user."""
    path = Path(mount_point)
    try:
        st = path.stat()
    except FileNotFoundError:
        system.run(["install", "-d", "-m", "0755", mount_point], sudo=True)
        st = path.stat()
    if as_user:
        uid, gid = os.geteuid(), os.getegid()
        if st.st_uid != uid or st.st_gid != gid:
            system.run(
                ["install", "-d", "-m", "0755", "-o", str(uid), "-g", str(gid), mount_point],
                sudo=True,
            )


# ------------------------------------------------------------------- luks --


def _mount_luks(op: _Operation) -> None:
    entry = op.entry
    device = entry.device
    mapper = entry.mapper
    if device is None or mapper is None:
        raise OperationError(f"entry {entry.name!r} (luks) requires 'device' and 'mapper'")

    mapper_path = Path(f"/dev/mapper/{mapper}")
    if not system.have("cryptsetup"):
        if op.dry_run:
            op.log(f"[{entry.name}] WARNING: cryptsetup not installed")
        else:
            raise OperationError("cryptsetup is not installed")

    if mapper_path.exists():
        op.log(f"[{entry.name}] LUKS container '{mapper}' already open")
    elif op.dry_run:
        if not Path(device).exists():
            op.log(f"[{entry.name}] WARNING: device {device} does not exist")
        op.log(f"[{entry.name}] WOULD open LUKS {device} -> {mapper} (auth '{entry.auth}')")
    else:
        if not Path(device).exists():
            raise OperationError(f"device {device} does not exist")
        secret = _password(op)
        op.log(f"[{entry.name}] opening LUKS {device} -> {mapper}")
        # cryptsetup reads the passphrase from stdin ('--key-file=-').
        system.run(
            ["cryptsetup", "open", device, mapper, "--key-file=-"],
            input=bytes(secret),
            sudo=True,
        )

    if system.is_mounted(entry.mount_point):
        op.log(f"[{entry.name}] already mounted at {entry.mount_point}")
        return
    if op.dry_run:
        op.log(f"[{entry.name}] WOULD mount {mapper_path} at {entry.mount_point}")
        return
    _ensure_dir(entry.mount_point)
    args = ["mount"]
    if entry.fstype:
        args += ["-t", entry.fstype]
    args += [str(mapper_path), entry.mount_point]
    op.log(f"[{entry.name}] mounting {entry.mount_point}")
    system.run(args, sudo=True)


def _unmount_luks(op: _Operation) -> None:
    entry = op.entry
    mapper = entry.mapper
    if mapper is None:
        raise OperationError(f"entry {entry.name!r} (luks) requires 'mapper'")
    mapper_path = Path(f"/dev/mapper/{mapper}")
    if system.is_mounted(entry.mount_point):
        if op.dry_run:
            op.log(f"[{entry.name}] WOULD unmount {entry.mount_point}")
        else:
            system.run(["umount", entry.mount_point], sudo=True)
    if mapper_path.exists():
        if op.dry_run:
            op.log(f"[{entry.name}] WOULD close LUKS container '{mapper}'")
        else:
            system.run(["cryptsetup", "close", mapper], sudo=True)
    if not system.is_mounted(entry.mount_point) and not mapper_path.exists():
        op.log(f"[{entry.name}] nothing to unmount")


# -------------------------------------------------------------------- nfs --


def _mount_nfs(op: _Operation) -> None:
    entry = op.entry
    source = entry.source
    if source is None:
        raise OperationError(f"entry {entry.name!r} (nfs) requires 'source'")
    if system.is_mounted(entry.mount_point):
        mounted = system.findmnt("SOURCE", entry.mount_point)
        if mounted != source:
            raise OperationError(
                f"{entry.mount_point} is mounted from {mounted!r}, expected {source!r}"
            )
        op.log(f"[{entry.name}] NFS already mounted at {entry.mount_point}")
        return
    if op.dry_run:
        op.log(f"[{entry.name}] WOULD mount NFS {source} at {entry.mount_point}")
        return
    _ensure_dir(entry.mount_point)
    args = ["mount", "-t", "nfs"]
    if entry.nfs_options:
        args += ["-o", entry.nfs_options]
    args += [source, entry.mount_point]
    op.log(f"[{entry.name}] mounting NFS {source} at {entry.mount_point}")
    system.run(args, sudo=True)


def _unmount_nfs(op: _Operation) -> None:
    entry = op.entry
    if not system.is_mounted(entry.mount_point):
        op.log(f"[{entry.name}] not mounted at {entry.mount_point} — nothing to do")
        return
    if op.dry_run:
        op.log(f"[{entry.name}] WOULD unmount {entry.mount_point}")
        return
    system.run(["umount", entry.mount_point], sudo=True)


# -------------------------------------------------------------- gocryptfs --


def _mount_gocryptfs(op: _Operation) -> None:
    entry = op.entry
    cipher_dir = entry.cipher_dir
    if cipher_dir is None:
        raise OperationError(f"entry {entry.name!r} (gocryptfs) requires 'cipher-dir'")
    if not system.have("gocryptfs"):
        if op.dry_run:
            op.log(f"[{entry.name}] WARNING: gocryptfs not installed")
        else:
            raise OperationError("gocryptfs is not installed")

    conf = Path(cipher_dir) / "gocryptfs.conf"
    if not conf.is_file():
        if op.dry_run:
            op.log(f"[{entry.name}] WARNING: {conf} not found (is the underlying share mounted?)")
        else:
            raise OperationError(f"{conf} not found — is the underlying filesystem mounted?")

    fstype = system.findmnt("FSTYPE", entry.mount_point)
    if fstype == "fuse.gocryptfs":
        op.log(f"[{entry.name}] gocryptfs already unlocked at {entry.mount_point}")
        return
    if fstype is not None:
        raise OperationError(f"{entry.mount_point} is occupied by filesystem {fstype!r}")

    options = list(entry.gocryptfs_options) or list(DEFAULT_GOCRYPTFS_OPTIONS)
    if op.dry_run:
        op.log(
            f"[{entry.name}] WOULD unlock gocryptfs {cipher_dir} -> {entry.mount_point} "
            f"(auth '{entry.auth}', options: {' '.join(options)})"
        )
        return

    # FUSE mounts by a normal user require the mount point to be user-owned.
    _ensure_dir(entry.mount_point, as_user=True)
    secret = _password(op)
    op.log(f"[{entry.name}] unlocking gocryptfs {cipher_dir} -> {entry.mount_point}")
    # gocryptfs reads the password from stdin when it is not a terminal.
    proc = system.run(
        ["gocryptfs", *options, cipher_dir, entry.mount_point],
        input=bytes(secret) + b"\n",
        check=False,
    )
    if system.findmnt("FSTYPE", entry.mount_point) != "fuse.gocryptfs":
        detail = proc.stderr.decode(errors="replace").strip()
        raise OperationError(
            f"gocryptfs failed to mount at {entry.mount_point}"
            + (f": {detail}" if detail else " (wrong password?)")
        )


def _unmount_gocryptfs(op: _Operation) -> None:
    entry = op.entry
    if system.findmnt("FSTYPE", entry.mount_point) != "fuse.gocryptfs":
        op.log(f"[{entry.name}] no gocryptfs mount at {entry.mount_point} — nothing to do")
        return
    if op.dry_run:
        op.log(f"[{entry.name}] WOULD unmount gocryptfs at {entry.mount_point}")
        return
    for tool in ("fusermount3", "fusermount"):
        if system.have(tool):
            system.run([tool, "-u", entry.mount_point], check=False)
            break
    if system.findmnt("FSTYPE", entry.mount_point) == "fuse.gocryptfs":
        raise OperationError(f"could not unmount {entry.mount_point}")


_MOUNT_HANDLERS = {"luks": _mount_luks, "nfs": _mount_nfs, "gocryptfs": _mount_gocryptfs}
_UNMOUNT_HANDLERS = {"luks": _unmount_luks, "nfs": _unmount_nfs, "gocryptfs": _unmount_gocryptfs}
