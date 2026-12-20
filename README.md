# cryptopener

Prompt **once**, then unlock and mount all encrypted volumes defined in a YAML
manifest. Built for the *dockerbox* homeserver (topic 1 of `server-improve`),
but usable anywhere.

(The repository directory is `mount-decrypt` — the historical name; the
package and CLI are `cryptopener`.)

## What it does

- Reads a manifest (`config/mounts.yml`) describing entries (LUKS volumes, NFS
  exports, gocryptfs cipher dirs) and named **auth methods**.
- Without arguments: mounts **all** entries in dependency order. It prompts
  only for auth methods that are actually used and only **once per method** —
  entries sharing a method share the password held in memory.
- `-e <name>`: process a single entry (its `depends-on` entries are pulled in).
- `--unmount [NAME|all]`: reverse operation (umount + close LUKS containers).
- `--dry-run`, `--validate`, `--list` helpers.
- On failure or interruption mid-plan it stops and reports what was and was
  not done (no rollback; already-mounted volumes stay mounted).

## Install via uv (from the git repo)

No manual clone needed — `uv tool install` fetches the repository itself, builds
an isolated environment, and puts `cryptopener` on your `PATH`:

```bash
uv tool install git+https://github.com/schumischumi/cryptopener.git
```

If uv reports the tool bin directory is not on your `PATH`, run
`uv tool update-shell` once (or restart your shell).

- Pin a revision by appending `@branch`, `@tag`, or `@commit` to the URL
  (e.g. `...cryptopener.git@main`); uv resolves and caches the checkout.
- Update: `uv tool upgrade cryptopener` · Remove: `uv tool uninstall cryptopener`
- One-off run without a permanent install:
  `uvx --from git+https://github.com/schumischumi/cryptopener.git cryptopener --version`

System prerequisites: Python ≥ 3.10 (uv can fetch one automatically), plus
`cryptsetup`, `gocryptfs`, `findmnt` (util-linux) and `sudo` — e.g. on
Debian/Ubuntu: `sudo apt install cryptsetup gocryptfs util-linux`.

Then point it at your manifest, e.g.
`cryptopener --validate --config /path/to/mounts.yml`.

## Quick start (dev / uv)

```bash
cd /home/user/git/mount-decrypt
uv sync                                  # creates .venv, installs deps + dev tools
uv run cryptopener --validate --config config/mounts.yml
uv run cryptopener --list    --config config/mounts.yml
uv run cryptopener --dry-run --config config/mounts.yml
uv run pytest -q
```

## Quality & security tooling (via uv + just)

All checks live in the `dev` dependency group, and every task is a `just`
recipe — `just` (or `just --list`) shows them all:

```bash
just install   # uv sync — runtime deps + dev tools (pytest, ruff, ty, bandit, pip-audit, detect-secrets, pytest-cov)
just check     # lint + format-check + types + security + dep audit + secrets + tests w/ coverage
```

| Tool           | Purpose                                        | Command                                              |
|----------------|------------------------------------------------|------------------------------------------------------|
| **ruff**       | lint + format (`[tool.ruff]` in pyproject)     | `uv run ruff check .` / `uv run ruff format .`       |
| **ty**         | static type checking                           | `uv run ty check`                                    |
| **bandit**     | security linter                                | `uv run bandit -c pyproject.toml -r .`               |
| **pip-audit**  | known CVEs in dependencies                     | `uv run pip-audit --skip-editable`                   |
| **detect-secrets** | scans for committed secrets vs baseline    | `uv run detect-secrets-hook --baseline .secrets.baseline <files>` |

Notes:

- **bandit** skips `B404`/`B603` (importing/using `subprocess` without a
  shell) because that is the project's security model: commands are argv
  lists built in `system.run()`, never shell strings. Tests (plain
  `assert`) are excluded from the scan.
- **pip-audit** uses `--skip-editable` so the local package itself is not
  looked up on PyPI.
- **detect-secrets**: `.secrets.baseline` is committed; regenerate it with
  `just secret-scan-baseline` after intentional changes. `just secret-scan`
  fails on any new secret. `detect-secrets-hook` only checks explicit file
  names (the justfile builds the list with `find`); since the project is a
  git repo, plain `uv run detect-secrets scan` enumerates tracked files
  automatically too, and the baseline doubles as a pre-commit hook.

## Testing

`just test` runs the suite; `just coverage` adds a report and fails below a
95% threshold (currently **100%**, 134 tests in ~0.2 s):

```bash
just test        # plain run
just coverage    # term-missing report, threshold 95%
```

Every external effect is faked: `system.run` / `have` / `findmnt` /
`is_mounted` / `exists` are monkeypatched and password prompts are replaced
— so the suite never mounts anything, never calls sudo/cryptsetup, and runs
safely anywhere (CI, containers, laptops). `tests/test_integration.py`
complements this with *real* calls (`system.run`, `findmnt`, `install`, and
a full gocryptfs mount/unmount roundtrip) that skip themselves when the
platform or tools are missing.
Tests may carry unused fixture parameters and signature-mimicking lambdas;
`ARG001`/`ARG005` are ignored for `tests/*` in the ruff config.

On the server (dockerbox) the plan is to run it from `/home/user/refactor`:

```bash
# after copying the project there
uv sync            # or: python3 -m venv .venv && .venv/bin/pip install -e .
.venv/bin/cryptopener --dry-run --config mounts.yml
.venv/bin/cryptopener --config mounts.yml        # prompts once, mounts all
```

## CLI

```
cryptopener [-c/--config PATH] [-e/--entry NAME]... [--unmount [NAME|all]]
              [--dry-run] [--validate] [--list] [--version]
```

Config resolution: `--config` → `$CRIPTOPENER_CONFIG` → `./mounts.yml` → `./config/mounts.yml`.

## Manifest format

The parser in `src/cryptopener/config.py` is the single source of truth for
the manifest format; `cryptopener --validate` checks a file against it.
`mounts.yml` is an example for dockerbox. Key concepts:

- **`auth-methods`**: named secrets. `type` is one of
  - `interactive-password` — prompted once via hidden input,
  - `keyfile` — first line of a file (no prompt),
  - `extpass` — first stdout line of a program (no prompt),
  - `none` — no secret.
- **`entries`**: `luks` (device+mapper+fstype), `nfs` (source+options),
  `gocryptfs` (cipher-dir+options). `auth` references an auth method;
  `depends-on` lists entries that must be mounted first.

Entries referencing the **same** auth method share the same password — that is
how "one password for all drives" is expressed in the manifest.

## Security notes

- Passwords live only as `bytearray` in the process memory for the runtime;
  they are zeroed on replacement and at exit (`SecretStore.wipe`).
- Passwords are passed to `cryptsetup`/`gocryptfs` **via stdin pipes only**
  (`--key-file=-`, and gocryptfs reads stdin when it is not a TTY — verified
  against gocryptfs `internal/readpassword/read.go`). Never in argv, never in
  a shell, never logged.
- Core dumps are disabled (`RLIMIT_CORE=0`) so secret memory cannot leak into
  a core file.
- Pure-Python caveat: intermediate `str` objects (e.g. from `getpass`) cannot
  be deterministically zeroed in CPython; we drop references immediately.
- Privileged operations use `sudo`; its password is prompted lazily on the first
  privileged call and cached thereafter, so re-running an already-mounted plan
  needs no sudo. gocryptfs runs as the invoking user with `-allow_other`
  (requires `user_allow_other` in `/etc/fuse.conf`).
- gocryptfs verification does not race the daemon: a non-zero exit fails fast
  with gocryptfs's own error message (verified empirically: rc=12, "Password
  incorrect."), and a successful start polls `findmnt` for up to 3 s before
  declaring failure.

## Relation to the old scripts

Replaces `mount-volumes.sh` (LUKS) and `mount-diskstation.sh` (NFS+gocryptfs;
its `media-encrypted` cipher dir was stale — the manifest uses the correct
`/mnt/diskstation/encrypted`). Docker start ordering is still enforced by
`/etc/systemd/system/docker.service.d/override.conf` on dockerbox; extending
it to `/mnt/diskstation` + `/srv/media` is a follow-up.

## Roadmap

- [x] Quality gate: ruff + ty + bandit + pip-audit + detect-secrets via uv + just (`just check`).
- [x] Full test coverage: `operations`, `system` and `cli` are covered (100%), plus real-OS integration smoke tests.
- [x] `git init` + `.secrets.baseline`.
- [x] Lazy sudo: no upfront `sudo -v` — prompted only when a privileged operation actually runs.
- [ ] Pre-commit hook (`detect-secrets-hook`) now that the project is versioned.

## License

MIT — see [LICENSE](LICENSE).
