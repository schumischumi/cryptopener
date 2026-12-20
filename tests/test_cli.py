"""Tests for the command line interface."""

import os
import runpy
import subprocess
import sys
import textwrap

import pytest

from cryptopener import system
from cryptopener.cli import build_parser, main
from cryptopener.operations import OperationError
from cryptopener.secrets import SecretError

GOOD = textwrap.dedent(
    """
    version: 1
    auth-methods:
      main:
        type: interactive-password
    entries:
      - name: vol1
        type: luks
        device: /dev/sda3
        mapper: volume01
        mount-point: /mnt/volume01
        fstype: ext4
        auth: main
      - name: share
        type: nfs
        source: host:/export
        mount-point: /mnt/share
    """
)


@pytest.fixture
def manifest_path(tmp_path):
    path = tmp_path / "mounts.yml"
    path.write_text(GOOD)
    return path


# ------------------------------------------------------------------ parser --


def test_parser_defaults():
    args = build_parser().parse_args([])
    assert args.config is None
    assert args.entry is None
    assert args.unmount is None
    assert args.dry_run is False


def test_parser_entry_repeatable():
    args = build_parser().parse_args(["-e", "a", "-e", "b"])
    assert args.entry == ["a", "b"]


def test_parser_unmount_defaults_to_all():
    assert build_parser().parse_args(["--unmount"]).unmount == "all"


def test_version_exits_zero(capsys):
    with pytest.raises(SystemExit) as excinfo:
        main(["--version"])
    assert excinfo.value.code == 0
    assert "cryptopener" in capsys.readouterr().out


def test_python_m_entrypoint(monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["cryptopener", "--version"])
    with pytest.raises(SystemExit) as excinfo:
        runpy.run_module("cryptopener", run_name="__main__")
    assert excinfo.value.code == 0
    assert "cryptopener" in capsys.readouterr().out


# ---------------------------------------------------------- config lookup --


def test_config_from_env(monkeypatch, tmp_path):
    path = tmp_path / "mounts.yml"
    path.write_text(GOOD)
    monkeypatch.setenv("CRIPTOPENER_CONFIG", str(path))
    monkeypatch.chdir(tmp_path)
    assert main(["--validate"]) == 0


def test_config_candidate_in_cwd(monkeypatch, tmp_path):
    (tmp_path / "mounts.yml").write_text(GOOD)
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("CRIPTOPENER_CONFIG", raising=False)
    assert main(["--validate"]) == 0


def test_no_config_found(monkeypatch, tmp_path, capsys):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("CRIPTOPENER_CONFIG", raising=False)
    assert main(["--validate"]) == 2
    assert "no config file found" in capsys.readouterr().err


def test_missing_config_exits_2(capsys):
    assert main(["--config", "/definitely/not/here.yml"]) == 2
    assert "config error" in capsys.readouterr().err


# --------------------------------------------------------------- validate --


def test_validate_ok(manifest_path, capsys):
    assert main(["--validate", "--config", str(manifest_path)]) == 0
    assert "manifest OK" in capsys.readouterr().out


# ------------------------------------------------------------------- list --


def test_list_prints_inventory(manifest_path, capsys):
    assert main(["--list", "--config", str(manifest_path)]) == 0
    out = capsys.readouterr().out
    assert "vol1" in out and "share" in out and "main" in out


def test_list_shows_keyfile_and_extpass_details(tmp_path, capsys):
    text = textwrap.dedent(
        """
        version: 1
        auth-methods:
          kf:
            type: keyfile
            key-file: /tmp/k
          ex:
            type: extpass
            extpass: "pass show x"
          ip:
            type: interactive-password
        entries:
          - name: a
            type: luks
            device: /dev/x
            mapper: x
            mount-point: /mnt/x
            auth: ip
        """
    )
    path = tmp_path / "m.yml"
    path.write_text(text)
    assert main(["--list", "--config", str(path)]) == 0
    out = capsys.readouterr().out
    assert "file=/tmp/k" in out and "cmd=" in out


# --------------------------------------------------------------- dry-run --


def test_dry_run(monkeypatch, manifest_path, capsys):
    monkeypatch.setattr(system, "findmnt", lambda field, mp: None)
    monkeypatch.setattr(system, "is_mounted", lambda mp: False)
    assert main(["--dry-run", "--config", str(manifest_path)]) == 0
    assert "WOULD" in capsys.readouterr().out


def test_unmount_entry_conflict(manifest_path, capsys):
    assert main(["--unmount", "--entry", "vol1", "--config", str(manifest_path)]) == 2
    assert "cannot be combined" in capsys.readouterr().err


def test_dry_run_unmount(monkeypatch, manifest_path, capsys):
    monkeypatch.setattr(system, "findmnt", lambda field, mp: None)
    monkeypatch.setattr(system, "is_mounted", lambda mp: True)
    assert main(["--unmount", "--dry-run", "--config", str(manifest_path)]) == 0
    assert "WOULD unmount" in capsys.readouterr().out


def test_unmount_all_flow(monkeypatch, manifest_path, capsys):
    monkeypatch.setattr(system, "run", lambda *a, **k: subprocess.CompletedProcess(a, 0, b"", b""))
    monkeypatch.setattr("cryptopener.cli.acquire_methods", lambda *a: None)
    unmounted: list[str] = []
    monkeypatch.setattr(
        "cryptopener.cli.unmount_entry",
        lambda entry, store, log, *, dry_run=False: unmounted.append(entry.name),
    )
    assert main(["--unmount", "--config", str(manifest_path)]) == 0
    assert unmounted == ["share", "vol1"]  # reverse of mount order
    assert "[share] unmounted" in capsys.readouterr().out


def test_unmount_single_entry(monkeypatch, manifest_path):
    monkeypatch.setattr(system, "run", lambda *a, **k: subprocess.CompletedProcess(a, 0, b"", b""))
    monkeypatch.setattr("cryptopener.cli.acquire_methods", lambda *a: None)
    unmounted: list[str] = []
    monkeypatch.setattr(
        "cryptopener.cli.unmount_entry",
        lambda entry, store, log, *, dry_run=False: unmounted.append(entry.name),
    )
    assert main(["--unmount", "vol1", "--config", str(manifest_path)]) == 0
    assert unmounted == ["vol1"]


def test_mount_flow_logs_mounted(monkeypatch, manifest_path, capsys):
    monkeypatch.setattr(system, "run", lambda *a, **k: subprocess.CompletedProcess(a, 0, b"", b""))
    monkeypatch.setattr("cryptopener.cli.acquire_methods", lambda *a: None)
    mounted: list[str] = []
    monkeypatch.setattr(
        "cryptopener.cli.mount_entry",
        lambda entry, store, log, *, dry_run=False: mounted.append(entry.name),
    )
    assert main(["--config", str(manifest_path)]) == 0
    assert mounted == ["vol1", "share"]
    out = capsys.readouterr().out
    assert "[vol1] mounted" in out and "[share] mounted" in out


def test_root_warning(monkeypatch, manifest_path, capsys):
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.setattr(system, "run", lambda *a, **k: subprocess.CompletedProcess(a, 0, b"", b""))
    monkeypatch.setattr("cryptopener.cli.acquire_methods", lambda *a: None)
    monkeypatch.setattr("cryptopener.cli.mount_entry", lambda *a, **k: None)
    assert main(["--config", str(manifest_path)]) == 0
    assert "running as root" in capsys.readouterr().out


# ------------------------------------------------------------ error paths --


def test_operation_error_exits_1(monkeypatch, manifest_path, capsys):
    monkeypatch.setattr(system, "run", lambda *a, **k: subprocess.CompletedProcess(a, 0, b"", b""))
    monkeypatch.setattr("cryptopener.cli.acquire_methods", lambda *a: None)

    def boom(entry, store, log, *, dry_run=False):
        raise OperationError("boom")

    monkeypatch.setattr("cryptopener.cli.mount_entry", boom)
    assert main(["--config", str(manifest_path)]) == 1
    assert "error: boom" in capsys.readouterr().err


def test_secret_error_exits_1(monkeypatch, manifest_path, capsys):
    monkeypatch.setattr(system, "run", lambda *a, **k: subprocess.CompletedProcess(a, 0, b"", b""))

    def boom(*a):
        raise SecretError("no password")

    monkeypatch.setattr("cryptopener.cli.acquire_methods", boom)
    assert main(["--config", str(manifest_path)]) == 1
    assert "error: no password" in capsys.readouterr().err


def test_mount_partial_failure_reports(monkeypatch, manifest_path, capsys):
    monkeypatch.setattr(system, "run", lambda *a, **k: subprocess.CompletedProcess(a, 0, b"", b""))
    monkeypatch.setattr("cryptopener.cli.acquire_methods", lambda *a: None)

    def flaky(entry, store, log, *, dry_run=False):
        if entry.name == "vol1":
            raise OperationError("boom")

    monkeypatch.setattr("cryptopener.cli.mount_entry", flaky)
    assert main(["--config", str(manifest_path)]) == 1
    captured = capsys.readouterr()
    assert "error: boom" in captured.err
    assert "done: nothing" in captured.out
    assert "not done: vol1, share" in captured.out


def test_mount_failure_keeps_progress_report(monkeypatch, manifest_path, capsys):
    monkeypatch.setattr(system, "run", lambda *a, **k: subprocess.CompletedProcess(a, 0, b"", b""))
    monkeypatch.setattr("cryptopener.cli.acquire_methods", lambda *a: None)

    def flaky(entry, store, log, *, dry_run=False):
        if entry.name == "share":
            raise OperationError("boom")

    monkeypatch.setattr("cryptopener.cli.mount_entry", flaky)
    assert main(["--config", str(manifest_path)]) == 1
    captured = capsys.readouterr()
    assert "done: vol1" in captured.out
    assert "not done: share" in captured.out


def test_mount_interrupted_reports(monkeypatch, manifest_path, capsys):
    monkeypatch.setattr(system, "run", lambda *a, **k: subprocess.CompletedProcess(a, 0, b"", b""))
    monkeypatch.setattr("cryptopener.cli.acquire_methods", lambda *a: None)

    def interrupt(entry, store, log, *, dry_run=False):
        raise KeyboardInterrupt

    monkeypatch.setattr("cryptopener.cli.mount_entry", interrupt)
    assert main(["--config", str(manifest_path)]) == 130
    captured = capsys.readouterr()
    assert "interrupted" in captured.err
    assert "not done: vol1, share" in captured.out


def test_password_prompt_interrupted(monkeypatch, manifest_path, capsys):
    monkeypatch.setattr(system, "run", lambda *a, **k: subprocess.CompletedProcess(a, 0, b"", b""))

    def interrupt(*a):
        raise KeyboardInterrupt

    monkeypatch.setattr("cryptopener.cli.acquire_methods", interrupt)
    assert main(["--config", str(manifest_path)]) == 130
    assert "interrupted" in capsys.readouterr().err


def test_command_error_exits_1(monkeypatch, manifest_path):
    def boom(*a, **k):
        raise system.CommandError(["sudo"], 1, b"denied")

    monkeypatch.setattr("cryptopener.cli.acquire_methods", lambda *a: None)
    monkeypatch.setattr("cryptopener.cli.mount_entry", boom)
    assert main(["--config", str(manifest_path)]) == 1


def test_fully_satisfied_plan_needs_no_sudo(monkeypatch, manifest_path):
    """Re-running an already-mounted plan must not invoke sudo at all."""
    calls: list[tuple[list[str], bool]] = []

    def fake_run(args, *, input=None, sudo=False, check=True):
        calls.append((list(args), sudo))
        return subprocess.CompletedProcess(args, 0, b"", b"")

    mounted = {"/mnt/volume01", "/mnt/share"}
    sources = {"/mnt/share": "host:/export"}

    monkeypatch.setattr(system, "run", fake_run)
    monkeypatch.setattr(system, "have", lambda cmd: True)
    monkeypatch.setattr(system, "is_mounted", lambda mp: mp in mounted)
    monkeypatch.setattr(system, "exists", lambda p: str(p) == "/dev/mapper/volume01")
    monkeypatch.setattr(
        system, "findmnt", lambda field, mp: sources.get(mp) if field == "SOURCE" else None
    )
    monkeypatch.setattr("cryptopener.cli.acquire_methods", lambda *a: None)

    assert main(["--config", str(manifest_path)]) == 0
    assert [c for c in calls if c[1]] == []  # zero sudo invocations
    assert calls == []  # in fact nothing privileged ran
