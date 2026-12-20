"""Tests for the in-memory secret store and secret acquisition helpers."""

import textwrap

import pytest

from cryptopener.auth import acquire_methods, methods_for
from cryptopener.config import load_manifest
from cryptopener.secrets import (
    SecretError,
    SecretStore,
    disable_core_dumps,
    prompt_password,
    read_keyfile,
    run_extpass,
)

GOOD = textwrap.dedent(
    """
    version: 1
    auth-methods:
      main:
        type: interactive-password
      other:
        type: keyfile
        key-file: /tmp/unused-key-file
    entries:
      - name: a
        type: luks
        device: /dev/x
        mapper: x
        mount-point: /mnt/x
        auth: main
      - name: b
        type: luks
        device: /dev/y
        mapper: y
        mount-point: /mnt/y
        auth: main
      - name: c
        type: nfs
        source: x:/y
        mount-point: /mnt/z
    """
)


def _write(tmp_path, text):
    path = tmp_path / "m.yml"
    path.write_text(text)
    return path


def test_store_set_get_wipe():
    store = SecretStore()
    secret = bytearray(b"secret")
    store.set("a", secret)
    assert "a" in store
    assert bytes(store.get("a")) == b"secret"
    store.wipe()
    assert "a" not in store
    assert bytes(secret) == b"\x00" * len(b"secret")


def test_store_replaces_and_zeroes_old():
    store = SecretStore()
    old = bytearray(b"oldpass")
    store.set("a", old)
    store.set("a", bytearray(b"new"))
    assert bytes(old) == b"\x00" * len(b"oldpass")
    assert bytes(store.get("a")) == b"new"


def test_wipe_idempotent():
    store = SecretStore()
    store.wipe()
    store.wipe()


def test_store_get_returns_copy():
    store = SecretStore()
    store.set("a", bytearray(b"secret"))
    got = store.get("a")
    got[:] = b"mangled"
    assert bytes(store.get("a")) == b"secret"


def test_read_keyfile_first_line(tmp_path):
    path = tmp_path / "key"
    path.write_bytes(b"hunter2\ntrailing\n")
    assert bytes(read_keyfile(str(path))) == b"hunter2"


def test_read_keyfile_no_trailing_newline(tmp_path):
    path = tmp_path / "key"
    path.write_bytes(b"hunter2")
    assert bytes(read_keyfile(str(path))) == b"hunter2"


def test_read_keyfile_empty(tmp_path):
    path = tmp_path / "key"
    path.write_bytes(b"\n")
    with pytest.raises(SecretError):
        read_keyfile(str(path))


def test_read_keyfile_missing(tmp_path):
    with pytest.raises(SecretError):
        read_keyfile(str(tmp_path / "ghost"))


def test_read_keyfile_first_line_spans_chunks(tmp_path):
    path = tmp_path / "key"
    path.write_bytes(b"k" * 5000 + b"\nsecond line\n")
    line = read_keyfile(str(path))
    assert len(line) == 5000
    assert line[:3] == b"kkk"


def test_methods_for_unique_in_order(tmp_path):
    manifest = load_manifest(_write(tmp_path, GOOD))
    plan = list(manifest.entries.values())
    methods = methods_for(plan, manifest)
    # 'a' and 'b' share 'main'; 'other' is never referenced
    assert [method.name for method in methods] == ["main"]


def test_acquire_keyfile_method(tmp_path):
    key = tmp_path / "k"
    key.write_bytes(b"abc123\n")
    text = textwrap.dedent(
        f"""
        version: 1
        auth-methods:
          main:
            type: keyfile
            key-file: {key}
        entries:
          - name: a
            type: luks
            device: /dev/x
            mapper: x
            mount-point: /mnt/x
            auth: main
        """
    )
    manifest = load_manifest(_write(tmp_path, text))
    store = SecretStore()
    acquire_methods(store, manifest, list(manifest.entries.values()), lambda _msg: None)
    assert bytes(store.get("main")) == b"abc123"
    store.wipe()


def test_acquire_skips_none_and_cached(tmp_path):
    manifest = load_manifest(_write(tmp_path, GOOD))
    store = SecretStore()
    store.set("main", bytearray(b"x"))
    # 'main' is cached -> acquire must not prompt (interactive would fail here)
    acquire_methods(store, manifest, list(manifest.entries.values()), lambda _msg: None)
    assert bytes(store.get("main")) == b"x"


# ---------------------------------------------------------- password input --


def test_prompt_password(monkeypatch):
    monkeypatch.setattr("cryptopener.secrets.getpass.getpass", lambda prompt: "hunter2")
    assert bytes(prompt_password("disk")) == b"hunter2"


def test_prompt_password_includes_description(monkeypatch):
    prompts: list[str] = []

    def fake_getpass(prompt):
        prompts.append(prompt)
        return "hunter2"

    monkeypatch.setattr("cryptopener.secrets.getpass.getpass", fake_getpass)
    prompt_password("disk", "all drives")
    assert "disk" in prompts[0] and "all drives" in prompts[0]


def test_prompt_password_empty_raises(monkeypatch):
    monkeypatch.setattr("cryptopener.secrets.getpass.getpass", lambda prompt: "")
    with pytest.raises(SecretError, match="empty password"):
        prompt_password("disk")


# ---------------------------------------------------------------- extpass --


def test_run_extpass_reads_first_line():
    assert bytes(run_extpass("echo hunter2")) == b"hunter2"


def test_run_extpass_failure_raises():
    with pytest.raises(SecretError, match="exited with"):
        run_extpass("false")


def test_run_extpass_missing_program_raises():
    with pytest.raises(SecretError, match="cannot run"):
        run_extpass("definitely-not-a-program-xyz")


def test_run_extpass_invalid_quoting_raises():
    with pytest.raises(SecretError, match="invalid extpass command"):
        run_extpass('"unterminated')


def test_run_extpass_empty_output_raises():
    with pytest.raises(SecretError, match="no password"):
        run_extpass("echo -n ''")


def test_run_extpass_empty_command_raises():
    with pytest.raises(SecretError, match="command is empty"):
        run_extpass("   ")


# ------------------------------------------------------------ core dumps --


def test_disable_core_dumps():
    resource = pytest.importorskip("resource")  # Linux only
    disable_core_dumps()
    assert resource.getrlimit(resource.RLIMIT_CORE) == (0, 0)


def test_disable_core_dumps_swallows_errors(monkeypatch):
    resource = pytest.importorskip("resource")

    def boom(*args):
        raise OSError("nope")

    monkeypatch.setattr(resource, "setrlimit", boom)
    disable_core_dumps()  # must not raise
