"""Tests for mount/unmount operations.

Every external effect is faked: no real cryptsetup/mount/findmnt calls, no
real filesystem changes outside ``tmp_path``. ``system.exists`` is controlled
via the fixture so device/mapper presence is deterministic; no stdlib methods
are patched.
"""

import os
import subprocess
from pathlib import Path

import pytest

from cryptopener import operations, system
from cryptopener.config import GocryptfsEntry, LuksEntry, NfsEntry
from cryptopener.operations import OperationError, mount_entry, unmount_entry
from cryptopener.secrets import SecretStore


@pytest.fixture
def env(monkeypatch):
    """Fake system layer; returns the mutable state the fakes read/write."""
    state: dict = {
        "calls": [],  # recorded (args, input, sudo) per system.run
        "mounted": set(),  # mountpoints considered mounted
        "fstypes": {},  # mountpoint -> fstype (findmnt FSTYPE)
        "sources": {},  # mountpoint -> source (findmnt SOURCE)
        "have": {"cryptsetup", "gocryptfs", "fusermount3"},
        "exists": set(),  # paths where system.exists() is True
        "gocryptfs_fails": False,  # gocryptfs exits non-zero (wrong password)
        "gocryptfs_no_mount": False,  # gocryptfs starts (rc=0) but never mounts
        "findmnt_lag": 0,  # number of FSTYPE lookups to report "not mounted"
    }

    def fake_run(args, *, input=None, sudo=False, check=True):
        args = list(args)
        state["calls"].append((args, input, sudo))
        if args[0] == "install":
            Path(args[-1]).mkdir(parents=True, exist_ok=True)
        elif args[0] == "mount":
            target = args[-1]
            state["mounted"].add(target)
            if "-t" in args:
                state["fstypes"][target] = args[args.index("-t") + 1]
        elif args[0] == "umount":
            target = args[-1]
            state["mounted"].discard(target)
            state["fstypes"].pop(target, None)
            state["sources"].pop(target, None)
        elif args[0] == "gocryptfs":
            if state["gocryptfs_fails"]:
                return subprocess.CompletedProcess(args, 12, b"", b"Password incorrect.")
            if not state["gocryptfs_no_mount"]:
                state["mounted"].add(args[-1])
                state["fstypes"][args[-1]] = "fuse.gocryptfs"
        elif args[0] in ("fusermount3", "fusermount"):
            state["mounted"].discard(args[-1])
            state["fstypes"].pop(args[-1], None)
        return subprocess.CompletedProcess(args, 0, b"", b"")

    def fake_findmnt(field, mountpoint):
        if field == "FSTYPE":
            if state["findmnt_lag"] > 0:
                state["findmnt_lag"] -= 1  # simulate a mount that appears late
                return None
            return state["fstypes"].get(mountpoint)
        if field == "SOURCE":
            return state["sources"].get(mountpoint)
        return None

    monkeypatch.setattr(system, "run", fake_run)
    monkeypatch.setattr(system, "have", lambda cmd: cmd in state["have"])
    monkeypatch.setattr(system, "is_mounted", lambda mp: mp in state["mounted"])
    monkeypatch.setattr(system, "findmnt", fake_findmnt)
    monkeypatch.setattr(system, "exists", lambda p: str(p) in state["exists"])
    return state


def luks_entry(
    mp: str,
    *,
    device: str = "/dev/sdx",
    mapper: str = "volx",
    fstype: str | None = "ext4",
    auth: str | None = "pw",
) -> LuksEntry:
    return LuksEntry(
        name="vol",
        type="luks",
        mount_point=mp,
        device=device,
        mapper=mapper,
        fstype=fstype,
        auth=auth,
        depends_on=(),
    )


def nfs_entry(
    mp: str,
    *,
    source: str = "host:/export",
    nfs_options: str | None = "ro,hard",
) -> NfsEntry:
    return NfsEntry(
        name="share",
        type="nfs",
        mount_point=mp,
        source=source,
        nfs_options=nfs_options,
        auth=None,
        depends_on=(),
    )


def goc_entry(mp: str, cipher_dir: str, *, auth: str | None = "pw") -> GocryptfsEntry:
    return GocryptfsEntry(
        name="media",
        type="gocryptfs",
        mount_point=mp,
        cipher_dir=cipher_dir,
        gocryptfs_options=(),
        auth=auth,
        depends_on=(),
    )


def _cipher_dir(tmp_path: Path) -> str:
    cipher = tmp_path / "cipher"
    cipher.mkdir()
    (cipher / "gocryptfs.conf").write_text("x")
    return str(cipher)


def _store() -> SecretStore:
    store = SecretStore()
    store.set("pw", bytearray(b"secret"))
    return store


# ------------------------------------------------------------------- luks --


def test_mount_luks_dry_run(env, tmp_path):
    mp = str(tmp_path / "mnt")
    env["exists"].add("/dev/sdx")
    messages: list[str] = []
    mount_entry(luks_entry(mp), SecretStore(), messages.append, dry_run=True)
    assert env["calls"] == []
    assert any("WOULD open LUKS" in m for m in messages)
    assert any("WOULD mount" in m for m in messages)


def test_mount_luks_device_missing_raises(env, tmp_path):
    with pytest.raises(OperationError, match="does not exist"):
        mount_entry(luks_entry(str(tmp_path / "mnt")), SecretStore(), lambda m: None)


def test_mount_luks_no_cryptsetup_dry_run_warns(env, tmp_path):
    env["have"].discard("cryptsetup")
    messages: list[str] = []
    mount_entry(luks_entry(str(tmp_path / "mnt")), SecretStore(), messages.append, dry_run=True)
    assert any("WARNING" in m for m in messages)
    assert env["calls"] == []


def test_mount_luks_no_cryptsetup_raises(env, tmp_path):
    env["have"].discard("cryptsetup")
    with pytest.raises(OperationError, match="not installed"):
        mount_entry(luks_entry(str(tmp_path / "mnt")), SecretStore(), lambda m: None)


def test_mount_luks_opens_and_mounts(env, tmp_path):
    mp = str(tmp_path / "mnt")
    env["exists"].add("/dev/sdx")
    messages: list[str] = []
    mount_entry(luks_entry(mp), _store(), messages.append)

    crypt = [c for c in env["calls"] if c[0][0] == "cryptsetup"]
    assert crypt[0][0] == ["cryptsetup", "open", "/dev/sdx", "volx", "--key-file=-"]
    assert crypt[0][1] == b"secret"  # password via stdin ...
    assert crypt[0][2] is True  # ... via sudo
    for args, _, _ in env["calls"]:
        assert b"secret" not in " ".join(args).encode()  # ... never in argv

    mounts = [c for c in env["calls"] if c[0][0] == "mount"]
    assert mounts[0][0] == ["mount", "-t", "ext4", "/dev/mapper/volx", mp]
    assert mounts[0][2] is True


def test_mount_luks_already_open_and_mounted(env, tmp_path):
    mp = str(tmp_path / "mnt")
    env["exists"].add("/dev/mapper/volx")
    env["mounted"].add(mp)
    messages: list[str] = []
    mount_entry(luks_entry(mp), SecretStore(), messages.append)  # no secret needed
    assert any("already open" in m for m in messages)
    assert any("already mounted" in m for m in messages)
    assert env["calls"] == []


def test_unmount_luks(env, tmp_path):
    mp = str(tmp_path / "mnt")
    env["mounted"].add(mp)
    env["exists"].add("/dev/mapper/volx")
    unmount_entry(luks_entry(mp), SecretStore(), lambda m: None)
    umounts = [c for c in env["calls"] if c[0][0] == "umount"]
    closes = [c for c in env["calls"] if c[0] == ["cryptsetup", "close", "volx"]]
    assert umounts and umounts[0][2] is True
    assert closes


def test_unmount_luks_dry_run(env, tmp_path):
    mp = str(tmp_path / "mnt")
    env["mounted"].add(mp)
    env["exists"].add("/dev/mapper/volx")
    messages: list[str] = []
    unmount_entry(luks_entry(mp), SecretStore(), messages.append, dry_run=True)
    assert env["calls"] == []
    assert any("WOULD unmount" in m for m in messages)
    assert any("WOULD close" in m for m in messages)


def test_unmount_luks_nothing_to_do(env, tmp_path):
    messages: list[str] = []
    unmount_entry(luks_entry(str(tmp_path / "mnt")), SecretStore(), messages.append)
    assert any("nothing to unmount" in m for m in messages)
    assert env["calls"] == []


# -------------------------------------------------------------------- nfs --


def test_mount_nfs_dry_run(env, tmp_path):
    messages: list[str] = []
    mount_entry(nfs_entry(str(tmp_path / "mnt")), SecretStore(), messages.append, dry_run=True)
    assert env["calls"] == []
    assert any("WOULD mount NFS" in m for m in messages)


def test_mount_nfs(env, tmp_path):
    mp = str(tmp_path / "mnt")
    mount_entry(nfs_entry(mp), SecretStore(), lambda m: None)
    mounts = [c for c in env["calls"] if c[0][0] == "mount"]
    assert mounts[0][0] == ["mount", "-t", "nfs", "-o", "ro,hard", "host:/export", mp]
    assert mounts[0][2] is True


def test_mount_nfs_already_mounted_same_source(env, tmp_path):
    mp = str(tmp_path / "mnt")
    env["mounted"].add(mp)
    env["sources"][mp] = "host:/export"
    messages: list[str] = []
    mount_entry(nfs_entry(mp), SecretStore(), messages.append)
    assert any("already mounted" in m for m in messages)
    assert env["calls"] == []


def test_mount_nfs_wrong_source_raises(env, tmp_path):
    mp = str(tmp_path / "mnt")
    env["mounted"].add(mp)
    env["sources"][mp] = "other:/export"
    with pytest.raises(OperationError, match="expected"):
        mount_entry(nfs_entry(mp), SecretStore(), lambda m: None)


def test_unmount_nfs(env, tmp_path):
    mp = str(tmp_path / "mnt")
    env["mounted"].add(mp)
    unmount_entry(nfs_entry(mp), SecretStore(), lambda m: None)
    assert any(c[0][0] == "umount" for c in env["calls"])


def test_unmount_nfs_dry_run(env, tmp_path):
    mp = str(tmp_path / "mnt")
    env["mounted"].add(mp)
    messages: list[str] = []
    unmount_entry(nfs_entry(mp), SecretStore(), messages.append, dry_run=True)
    assert env["calls"] == []
    assert any("WOULD unmount" in m for m in messages)


def test_unmount_nfs_not_mounted(env, tmp_path):
    messages: list[str] = []
    unmount_entry(nfs_entry(str(tmp_path / "mnt")), SecretStore(), messages.append)
    assert any("nothing to do" in m for m in messages)
    assert env["calls"] == []


# -------------------------------------------------------------- gocryptfs --


def test_mount_gocryptfs_dry_run(env, tmp_path):
    messages: list[str] = []
    mount_entry(
        goc_entry(str(tmp_path / "mnt"), _cipher_dir(tmp_path)),
        SecretStore(),
        messages.append,
        dry_run=True,
    )
    assert env["calls"] == []
    assert any("WOULD unlock gocryptfs" in m for m in messages)


def test_mount_gocryptfs(env, tmp_path):
    mp = str(tmp_path / "mnt")
    cipher = _cipher_dir(tmp_path)
    messages: list[str] = []
    mount_entry(goc_entry(mp, cipher), _store(), messages.append)
    gocs = [c for c in env["calls"] if c[0][0] == "gocryptfs"]
    assert gocs[0][0] == ["gocryptfs", "-allow_other", cipher, mp]
    assert gocs[0][1] == b"secret\n"  # password via stdin
    assert gocs[0][2] is False  # runs as the invoking user, not via sudo
    assert mp in env["mounted"]


def test_mount_gocryptfs_conf_missing_raises(env, tmp_path):
    with pytest.raises(OperationError, match="not found"):
        mount_entry(
            goc_entry(str(tmp_path / "mnt"), str(tmp_path / "nope")), SecretStore(), lambda m: None
        )


def test_mount_gocryptfs_no_binary_dry_run_warns(env, tmp_path):
    env["have"].discard("gocryptfs")
    messages: list[str] = []
    mount_entry(
        goc_entry(str(tmp_path / "mnt"), _cipher_dir(tmp_path)),
        SecretStore(),
        messages.append,
        dry_run=True,
    )
    assert any("WARNING" in m for m in messages)


def test_mount_gocryptfs_no_binary_raises(env, tmp_path):
    env["have"].discard("gocryptfs")
    with pytest.raises(OperationError, match="not installed"):
        mount_entry(goc_entry(str(tmp_path / "mnt"), "/x"), SecretStore(), lambda m: None)


def test_mount_gocryptfs_conf_missing_dry_run_warns(env, tmp_path):
    messages: list[str] = []
    mount_entry(
        goc_entry(str(tmp_path / "mnt"), str(tmp_path / "nope")),
        SecretStore(),
        messages.append,
        dry_run=True,
    )
    assert any("WARNING" in m for m in messages)
    assert env["calls"] == []


def test_mount_gocryptfs_occupied_raises(env, tmp_path):
    mp = str(tmp_path / "mnt")
    env["fstypes"][mp] = "ext4"
    with pytest.raises(OperationError, match="occupied"):
        mount_entry(goc_entry(mp, _cipher_dir(tmp_path)), SecretStore(), lambda m: None)


def test_mount_gocryptfs_already_unlocked(env, tmp_path):
    mp = str(tmp_path / "mnt")
    env["fstypes"][mp] = "fuse.gocryptfs"
    messages: list[str] = []
    mount_entry(goc_entry(mp, _cipher_dir(tmp_path)), SecretStore(), messages.append)
    assert any("already unlocked" in m for m in messages)
    assert env["calls"] == []


def test_mount_gocryptfs_failure_raises(env, tmp_path):
    # Non-zero exit (e.g. wrong password) fails fast with gocryptfs's message.
    mp = str(tmp_path / "mnt")
    env["gocryptfs_fails"] = True
    with pytest.raises(OperationError, match=r"failed to mount.*Password incorrect"):
        mount_entry(goc_entry(mp, _cipher_dir(tmp_path)), _store(), lambda m: None)


def test_mount_gocryptfs_waits_for_late_mount(env, tmp_path, monkeypatch):
    # Daemon started (rc=0) but the mount appears only after a couple of polls.
    mp = str(tmp_path / "mnt")
    env["findmnt_lag"] = 2
    monkeypatch.setattr(operations, "GOCRYPTFS_POLL_INTERVAL", 0.0)
    mount_entry(goc_entry(mp, _cipher_dir(tmp_path)), _store(), lambda m: None)
    assert mp in env["mounted"]


def test_mount_gocryptfs_timeout_raises(env, tmp_path, monkeypatch):
    # Daemon started (rc=0) but nothing ever appears — the poll must give up.
    mp = str(tmp_path / "mnt")
    env["gocryptfs_no_mount"] = True
    monkeypatch.setattr(operations, "GOCRYPTFS_MOUNT_TIMEOUT", 0.0)
    with pytest.raises(OperationError, match="failed to mount"):
        mount_entry(goc_entry(mp, _cipher_dir(tmp_path)), _store(), lambda m: None)


def test_unmount_gocryptfs(env, tmp_path):
    mp = str(tmp_path / "mnt")
    env["fstypes"][mp] = "fuse.gocryptfs"
    env["mounted"].add(mp)
    unmount_entry(goc_entry(mp, _cipher_dir(tmp_path)), SecretStore(), lambda m: None)
    assert any(c[0][0] == "fusermount3" for c in env["calls"])


def test_unmount_gocryptfs_dry_run(env, tmp_path):
    mp = str(tmp_path / "mnt")
    env["fstypes"][mp] = "fuse.gocryptfs"
    messages: list[str] = []
    unmount_entry(goc_entry(mp, "/x"), SecretStore(), messages.append, dry_run=True)
    assert env["calls"] == []
    assert any("WOULD unmount gocryptfs" in m for m in messages)


def test_unmount_gocryptfs_not_mounted(env, tmp_path):
    messages: list[str] = []
    unmount_entry(goc_entry(str(tmp_path / "mnt"), "/x"), SecretStore(), messages.append)
    assert any("nothing to do" in m for m in messages)
    assert env["calls"] == []


def test_unmount_gocryptfs_could_not_unmount(env, tmp_path):
    mp = str(tmp_path / "mnt")
    env["fstypes"][mp] = "fuse.gocryptfs"
    env["have"].discard("fusermount3")
    with pytest.raises(OperationError, match="could not unmount"):
        unmount_entry(goc_entry(mp, _cipher_dir(tmp_path)), SecretStore(), lambda m: None)


# ---------------------------------------------------------------- secrets --


def test_password_missing_auth_raises(env, tmp_path):
    env["exists"].add("/dev/sdx")
    with pytest.raises(OperationError, match="no auth method"):
        mount_entry(luks_entry(str(tmp_path / "mnt"), auth=None), SecretStore(), lambda m: None)


def test_password_not_cached_raises(env, tmp_path):
    env["exists"].add("/dev/sdx")
    with pytest.raises(OperationError, match="no secret cached"):
        mount_entry(luks_entry(str(tmp_path / "mnt")), SecretStore(), lambda m: None)


def test_ensure_dir_chowns_mountpoint_for_user(env, tmp_path, monkeypatch):
    mp = str(tmp_path / "mnt")
    monkeypatch.setattr(os, "geteuid", lambda: 12345)
    monkeypatch.setattr(os, "getegid", lambda: 12345)
    mount_entry(goc_entry(mp, _cipher_dir(tmp_path)), _store(), lambda m: None)
    chowns = [c for c in env["calls"] if "-o" in c[0]]
    assert chowns and chowns[0][0][chowns[0][0].index("-o") + 1] == "12345"
