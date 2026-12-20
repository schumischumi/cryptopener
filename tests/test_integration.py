"""Integration smoke tests against the real OS.

The unit suite fakes every external effect; these tests exercise the *real*
``system.run`` / ``system.findmnt`` / ``install`` and — where FUSE is
available — a full gocryptfs mount/unmount roundtrip. Only side-effect-free
or user-owned operations (no sudo, no system mount points), so they are safe
anywhere; each skips itself when the platform or tools are missing.
"""

import shutil
import sys
import time
from pathlib import Path

import pytest

from cryptopener import system

needs_linux = pytest.mark.skipif(sys.platform != "linux", reason="Linux tools required")
needs_install = pytest.mark.skipif(shutil.which("install") is None, reason="install not installed")
needs_fuse = pytest.mark.skipif(
    not Path("/dev/fuse").exists()
    or shutil.which("gocryptfs") is None
    or shutil.which("fusermount3") is None,
    reason="FUSE or gocryptfs/fusermount3 not available",
)


@needs_linux
def test_run_real_program():
    proc = system.run(["echo", "integration"])
    assert proc.returncode == 0
    assert proc.stdout.strip() == b"integration"


@needs_linux
def test_run_real_failure():
    with pytest.raises(system.CommandError):
        system.run(["false"])


@needs_linux
@needs_install
def test_real_install_creates_directory(tmp_path):
    # The exact call _ensure_dir() makes (minus sudo, which needs root).
    target = tmp_path / "mnt"
    system.run(["install", "-d", "-m", "0755", str(target)])
    assert target.is_dir()
    assert target.stat().st_mode & 0o777 == 0o755


@needs_linux
def test_real_findmnt(tmp_path):
    plain = tmp_path / "plain"
    plain.mkdir()
    assert not system.is_mounted(str(plain))
    assert system.findmnt("FSTYPE", "/")  # / is always a mountpoint
    assert system.findmnt("FSTYPE", str(plain)) is None


@needs_linux
@needs_fuse
def test_real_gocryptfs_mount_roundtrip(tmp_path):
    """The production gocryptfs path, for real: daemonize + poll + unmount."""
    cipher = tmp_path / "cipher"
    plain = tmp_path / "plain"
    cipher.mkdir()
    plain.mkdir()
    # Two password lines: non-TTY gocryptfs reads one; confirm prompts read two.
    system.run(["gocryptfs", "-init", str(cipher)], input=b"testpw\ntestpw\n")
    proc = system.run(["gocryptfs", str(cipher), str(plain)], input=b"testpw\n", check=False)
    try:
        assert proc.returncode == 0, proc.stderr.decode(errors="replace")
        # Same wait the production code does: the daemon mounts asynchronously.
        deadline = time.monotonic() + 5.0
        while system.findmnt("FSTYPE", str(plain)) != "fuse.gocryptfs":
            if time.monotonic() >= deadline:
                pytest.fail("gocryptfs did not mount within 5 s")
            time.sleep(0.2)
    finally:
        system.run(["fusermount3", "-u", str(plain)], check=False)
    assert system.findmnt("FSTYPE", str(plain)) is None
