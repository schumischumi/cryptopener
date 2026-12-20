"""Tests for auth-method secret acquisition."""

import pytest

from cryptopener.auth import acquire_methods
from cryptopener.config import AuthMethod, LuksEntry, Manifest
from cryptopener.secrets import SecretError, SecretStore


def _manifest(method: AuthMethod) -> Manifest:
    entry = LuksEntry(
        name="a",
        type="luks",
        mount_point="/mnt/a",
        device="/dev/x",
        mapper="x",
        fstype=None,
        auth="m",
        depends_on=(),
    )
    return Manifest(version=1, auth_methods={"m": method}, entries={"a": entry})


def test_acquire_interactive_password(monkeypatch):
    manifest = _manifest(AuthMethod(name="m", type="interactive-password", description="d"))
    monkeypatch.setattr(
        "cryptopener.auth.prompt_password",
        lambda label, description=None: bytearray(b"pw"),
    )
    messages: list[str] = []
    store = SecretStore()
    acquire_methods(store, manifest, list(manifest.entries.values()), messages.append)
    assert bytes(store.get("m")) == b"pw"
    assert messages  # logged that a password was requested


def test_acquire_keyfile_without_key_file_raises():
    # Cannot happen via load_manifest (parse-time validation); defensive branch.
    manifest = _manifest(AuthMethod(name="m", type="keyfile", key_file=None))
    with pytest.raises(SecretError, match="no key file"):
        acquire_methods(SecretStore(), manifest, list(manifest.entries.values()), lambda msg: None)


def test_acquire_extpass_without_command_raises():
    manifest = _manifest(AuthMethod(name="m", type="extpass", extpass=None))
    with pytest.raises(SecretError, match="no extpass command"):
        acquire_methods(SecretStore(), manifest, list(manifest.entries.values()), lambda msg: None)


def test_acquire_extpass_runs_program(monkeypatch):
    manifest = _manifest(AuthMethod(name="m", type="extpass", extpass="pass show x"))
    monkeypatch.setattr("cryptopener.auth.run_extpass", lambda cmd: bytearray(b"pw"))
    store = SecretStore()
    acquire_methods(store, manifest, list(manifest.entries.values()), lambda msg: None)
    assert bytes(store.get("m")) == b"pw"


def test_acquire_keyfile_reads_file(tmp_path):
    key = tmp_path / "k"
    key.write_bytes(b"abc123\n")
    manifest = _manifest(AuthMethod(name="m", type="keyfile", key_file=str(key)))
    store = SecretStore()
    acquire_methods(store, manifest, list(manifest.entries.values()), lambda msg: None)
    assert bytes(store.get("m")) == b"abc123"


def test_acquire_unsupported_type_raises():
    manifest = _manifest(AuthMethod(name="m", type="bogus"))
    with pytest.raises(SecretError, match="unsupported auth method type"):
        acquire_methods(SecretStore(), manifest, list(manifest.entries.values()), lambda msg: None)


def test_acquire_skips_none_type():
    manifest = _manifest(AuthMethod(name="m", type="none"))
    store = SecretStore()
    acquire_methods(store, manifest, list(manifest.entries.values()), lambda msg: None)
    assert "m" not in store


def test_acquire_does_not_prompt_when_cached(monkeypatch):
    manifest = _manifest(AuthMethod(name="m", type="interactive-password"))

    def no_prompt(label, description=None):
        raise AssertionError("must not prompt when the secret is cached")

    monkeypatch.setattr("cryptopener.auth.prompt_password", no_prompt)
    store = SecretStore()
    store.set("m", bytearray(b"x"))
    acquire_methods(store, manifest, list(manifest.entries.values()), lambda msg: None)
    assert bytes(store.get("m")) == b"x"
