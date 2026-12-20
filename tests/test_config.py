"""Tests for manifest loading, validation and planning."""

import textwrap

import pytest

from cryptopener.config import ConfigError, NfsEntry, load_manifest, resolve_plan

GOOD = textwrap.dedent(
    """
    version: 1
    auth-methods:
      main:
        type: interactive-password
        description: one password for everything
    entries:
      - name: vol1
        type: luks
        device: /dev/sda3
        mapper: volume01
        mount-point: /mnt/volume01
        fstype: ext4
        auth: main
      - name: nfs
        type: nfs
        source: 10.0.0.1:/export
        mount-point: /mnt/nfs
      - name: media
        type: gocryptfs
        cipher-dir: /mnt/nfs/encrypted
        mount-point: /srv/media
        depends-on: [nfs]
        auth: main
    """
)


def write(tmp_path, text):
    path = tmp_path / "mounts.yml"
    path.write_text(text)
    return path


def test_load_and_order(tmp_path):
    manifest = load_manifest(write(tmp_path, GOOD))
    plan = resolve_plan(manifest)
    assert [entry.name for entry in plan] == ["vol1", "nfs", "media"]


def test_select_expands_dependencies(tmp_path):
    manifest = load_manifest(write(tmp_path, GOOD))
    plan = resolve_plan(manifest, ["media"])
    assert [entry.name for entry in plan] == ["nfs", "media"]


def test_select_single_without_deps(tmp_path):
    manifest = load_manifest(write(tmp_path, GOOD))
    plan = resolve_plan(manifest, ["vol1"])
    assert [entry.name for entry in plan] == ["vol1"]


def test_unknown_entry(tmp_path):
    manifest = load_manifest(write(tmp_path, GOOD))
    with pytest.raises(ConfigError):
        resolve_plan(manifest, ["nope"])


def test_unknown_auth_reference(tmp_path):
    text = GOOD.replace("auth: main", "auth: ghost")
    with pytest.raises(ConfigError):
        load_manifest(write(tmp_path, text))


def test_dependency_cycle(tmp_path):
    cyclic = textwrap.dedent(
        """
        version: 1
        entries:
          - name: a
            type: nfs
            source: x:/y
            mount-point: /mnt/a
            depends-on: [b]
          - name: b
            type: nfs
            source: x:/z
            mount-point: /mnt/b
            depends-on: [a]
        """
    )
    with pytest.raises(ConfigError, match="cycle"):
        load_manifest(write(tmp_path, cyclic))


def test_missing_required_field(tmp_path):
    text = GOOD.replace("    device: /dev/sda3\n", "")
    with pytest.raises(ConfigError):
        load_manifest(write(tmp_path, text))


def test_duplicate_entry_name(tmp_path):
    text = GOOD.replace("  - name: nfs", "  - name: vol1")
    with pytest.raises(ConfigError):
        load_manifest(write(tmp_path, text))


def test_duplicate_mount_point(tmp_path):
    text = GOOD.replace("mount-point: /mnt/nfs", "mount-point: /mnt/volume01")
    with pytest.raises(ConfigError, match="share mount point"):
        load_manifest(write(tmp_path, text))


def test_luks_requires_auth(tmp_path):
    text = textwrap.dedent(
        """
        version: 1
        entries:
          - name: vol1
            type: luks
            device: /dev/sda3
            mapper: volume01
            mount-point: /mnt/volume01
        """
    )
    with pytest.raises(ConfigError):
        load_manifest(write(tmp_path, text))


def test_keyfile_requires_key_file(tmp_path):
    text = textwrap.dedent(
        """
        version: 1
        auth-methods:
          k:
            type: keyfile
        entries:
          - name: vol1
            type: luks
            device: /dev/sda3
            mapper: volume01
            mount-point: /mnt/volume01
            auth: k
        """
    )
    with pytest.raises(ConfigError):
        load_manifest(write(tmp_path, text))


def test_auth_none_rejected_for_luks(tmp_path):
    text = textwrap.dedent(
        """
        version: 1
        auth-methods:
          nothing:
            type: none
        entries:
          - name: vol1
            type: luks
            device: /dev/sda3
            mapper: volume01
            mount-point: /mnt/volume01
            auth: nothing
        """
    )
    with pytest.raises(ConfigError):
        load_manifest(write(tmp_path, text))


def test_nfs_without_auth_allowed(tmp_path):
    manifest = load_manifest(write(tmp_path, GOOD))
    nfs = manifest.entries["nfs"]
    assert nfs.auth is None


def test_unsupported_version(tmp_path):
    text = GOOD.replace("version: 1", "version: 2")
    with pytest.raises(ConfigError, match="unsupported version"):
        load_manifest(write(tmp_path, text))


def test_top_level_not_mapping(tmp_path):
    with pytest.raises(ConfigError, match="top level"):
        load_manifest(write(tmp_path, "- just\n- a list\n"))


def test_auth_method_not_mapping(tmp_path):
    text = textwrap.dedent(
        """
        version: 1
        auth-methods:
          bad: not-a-mapping
        entries:
          - name: a
            type: nfs
            source: x:/y
            mount-point: /mnt/a
        """
    )
    with pytest.raises(ConfigError, match="must be a mapping"):
        load_manifest(write(tmp_path, text))


def test_entry_not_mapping(tmp_path):
    text = textwrap.dedent(
        """
        version: 1
        entries:
          - not-a-mapping
        """
    )
    with pytest.raises(ConfigError, match="each entry must be a mapping"):
        load_manifest(write(tmp_path, text))


def test_empty_entries_rejected(tmp_path):
    text = textwrap.dedent(
        """
        version: 1
        entries: []
        """
    )
    with pytest.raises(ConfigError, match="non-empty"):
        load_manifest(write(tmp_path, text))


def test_invalid_entry_name(tmp_path):
    text = GOOD.replace("name: vol1", "name: _bad")
    with pytest.raises(ConfigError, match="invalid entry name"):
        load_manifest(write(tmp_path, text))


def test_gocryptfs_options_must_be_list(tmp_path):
    text = textwrap.dedent(
        """
        version: 1
        auth-methods:
          main:
            type: interactive-password
        entries:
          - name: media
            type: gocryptfs
            cipher-dir: /mnt/e
            mount-point: /srv/media
            gocryptfs-options: not-a-list
            auth: main
        """
    )
    with pytest.raises(ConfigError, match="gocryptfs-options"):
        load_manifest(write(tmp_path, text))


def test_depends_on_must_be_list(tmp_path):
    text = GOOD.replace("depends-on: [nfs]", "depends-on: not-a-list")
    with pytest.raises(ConfigError, match="depends-on"):
        load_manifest(write(tmp_path, text))


def test_extpass_requires_command(tmp_path):
    text = textwrap.dedent(
        """
        version: 1
        auth-methods:
          k:
            type: extpass
        entries:
          - name: a
            type: nfs
            source: x:/y
            mount-point: /mnt/a
        """
    )
    with pytest.raises(ConfigError, match="extpass"):
        load_manifest(write(tmp_path, text))


def test_nfs_options_preserved(tmp_path):
    text = GOOD.replace(
        "source: 10.0.0.1:/export", "source: 10.0.0.1:/export\n    nfs-options: ro,hard"
    )
    manifest = load_manifest(write(tmp_path, text))
    nfs = manifest.entries["nfs"]
    assert isinstance(nfs, NfsEntry)
    assert nfs.nfs_options == "ro,hard"


def test_broken_yaml(tmp_path):
    with pytest.raises(ConfigError, match="cannot parse"):
        load_manifest(write(tmp_path, "version: 1\n  bad: indent\n"))


def test_auth_methods_must_be_mapping(tmp_path):
    text = (
        "version: 1\n"
        "auth-methods: [list]\n"
        "entries:\n"
        "  - name: a\n"
        "    type: nfs\n"
        "    source: x:/y\n"
        "    mount-point: /mnt/a\n"
    )
    with pytest.raises(ConfigError, match="auth-methods"):
        load_manifest(write(tmp_path, text))


def test_invalid_auth_type(tmp_path):
    text = (
        "version: 1\n"
        "auth-methods:\n"
        "  k:\n"
        "    type: bogus\n"
        "entries:\n"
        "  - name: a\n"
        "    type: nfs\n"
        "    source: x:/y\n"
        "    mount-point: /mnt/a\n"
    )
    with pytest.raises(ConfigError, match="'type' must be one of"):
        load_manifest(write(tmp_path, text))


def test_invalid_entry_type(tmp_path):
    text = "version: 1\nentries:\n  - name: a\n    type: bogus\n    mount-point: /mnt/a\n"
    with pytest.raises(ConfigError, match="'type' must be one of"):
        load_manifest(write(tmp_path, text))


def test_missing_mount_point(tmp_path):
    text = "version: 1\nentries:\n  - name: a\n    type: nfs\n    source: x:/y\n"
    with pytest.raises(ConfigError, match="mount-point"):
        load_manifest(write(tmp_path, text))


def test_gocryptfs_options_elements_must_be_strings(tmp_path):
    text = textwrap.dedent(
        """
        version: 1
        auth-methods:
          main:
            type: interactive-password
        entries:
          - name: media
            type: gocryptfs
            cipher-dir: /mnt/e
            mount-point: /srv/media
            gocryptfs-options: [1, 2]
            auth: main
        """
    )
    with pytest.raises(ConfigError, match="gocryptfs-options"):
        load_manifest(write(tmp_path, text))


def test_depends_on_elements_must_be_strings(tmp_path):
    text = GOOD.replace("depends-on: [nfs]", "depends-on: [1]")
    with pytest.raises(ConfigError, match="depends-on"):
        load_manifest(write(tmp_path, text))


def test_depends_on_unknown_entry(tmp_path):
    text = GOOD.replace("depends-on: [nfs]", "depends-on: [ghost]")
    with pytest.raises(ConfigError, match="unknown entry"):
        load_manifest(write(tmp_path, text))


def test_luks_requires_device_and_mapper(tmp_path):
    text = "version: 1\nentries:\n  - name: a\n    type: luks\n    mount-point: /mnt/a\n"
    with pytest.raises(ConfigError, match="device"):
        load_manifest(write(tmp_path, text))


def test_nfs_requires_source(tmp_path):
    text = "version: 1\nentries:\n  - name: a\n    type: nfs\n    mount-point: /mnt/a\n"
    with pytest.raises(ConfigError, match="source"):
        load_manifest(write(tmp_path, text))


def test_gocryptfs_requires_cipher_dir(tmp_path):
    text = "version: 1\nentries:\n  - name: a\n    type: gocryptfs\n    mount-point: /mnt/a\n"
    with pytest.raises(ConfigError, match="cipher-dir"):
        load_manifest(write(tmp_path, text))
