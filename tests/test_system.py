"""Tests for the external-command wrappers."""

import pytest

from cryptopener import system
from cryptopener.system import CommandError, findmnt, have, is_mounted, run


def test_run_captures_stdout():
    proc = run(["echo", "hi"])
    assert proc.returncode == 0
    assert proc.stdout == b"hi\n"


def test_run_feeds_stdin():
    proc = run(["cat"], input=b"x")
    assert proc.stdout == b"x"


def test_run_raises_command_error_on_failure():
    with pytest.raises(CommandError) as excinfo:
        run(["false"])
    assert excinfo.value.returncode == 1


def test_run_check_false_returns_failed_process():
    proc = run(["false"], check=False)
    assert proc.returncode != 0


def test_run_error_message_includes_stderr():
    with pytest.raises(CommandError, match="boom"):
        run(["sh", "-c", "echo boom >&2; exit 3"])


def test_run_missing_program(monkeypatch):
    monkeypatch.setattr(system, "which", lambda cmd: None)
    with pytest.raises(CommandError, match="program not found"):
        run(["definitely-not-a-program-xyz"])


def test_run_missing_program_with_sudo(monkeypatch):
    monkeypatch.setattr(system, "which", lambda cmd: None)
    with pytest.raises(CommandError, match="program not found"):
        run(["anything"], sudo=True)


def test_have():
    assert have("sh")
    assert not have("definitely-not-a-program-xyz")


def test_is_mounted():
    assert is_mounted("/")
    assert not is_mounted("/definitely-not-a-mountpoint-xyz")


def test_findmnt_unknown_mountpoint():
    assert findmnt("SOURCE", "/definitely-not-a-mountpoint-xyz") is None


def test_findmnt_mounted_root():
    assert findmnt("FSTYPE", "/")  # / is always a mountpoint


def test_exists_and_is_file(tmp_path):
    target = tmp_path / "f"
    target.write_text("x")
    assert system.exists(str(target))
    assert system.is_file(str(target))
    assert not system.exists(str(tmp_path / "ghost"))
    assert not system.is_file(str(tmp_path))
