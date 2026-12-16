# abox e2e tests

End-to-end tests drive the real `abox` binary against a live VM backend. They are
behind the `e2e` build tag:

```bash
make build
make test-e2e          # full suite (45m timeout)
make test-e2e-short    # smoke subset (-short)
make test-e2e-all      # matrix across base images
```

`TestMain` starts one shared privilege helper under `sudo` for the whole run,
which is the only sudo prompt. To reuse a helper you already started, set
`ABOX_PRIVILEGE_SOCKET` and `ABOX_PRIVILEGE_TOKEN` (see
[docs/privilege-helper.md](../docs/privilege-helper.md)).

Useful environment variables:

| Variable | Purpose |
|---|---|
| `ABOX_E2E_BASE` | Base image to create instances from |
| `ABOX_BACKEND` | Backend under test (defaults to the registry default) |
| `ABOX_E2E_SECOND_USER` | Opt in to the multi-user test (below) |

## Multi-user e2e (`TestMultiUser`)

`TestMultiUser` runs two local accounts with same-named instances on one
libvirt host. It checks that:

- per-user domain and bridge names don't collide;
- neither account can read the other's instance data or disks;
- the second account stopping or removing its instance leaves the first
  account's VM running with egress enforced.

The test skips unless `ABOX_E2E_SECOND_USER` is set. Host setup, done once:

1. Create a second account and give it libvirt access. Do **not** add it to the
   QEMU group (`libvirt-qemu`/`qemu`), because the test checks that it can't read
   your disks:
   ```bash
   sudo useradd -m aboxe2e
   sudo usermod -aG libvirt aboxe2e
   ```
2. Allow the test runner to act as that account without a password, and to
   start a privilege helper for it. For example, in `/etc/sudoers.d/abox-e2e`:
   ```
   <runner> ALL=(aboxe2e) NOPASSWD: ALL
   <runner> ALL=(root) NOPASSWD: /tmp/abox-e2e-mu-*/abox privilege-helper *
   ```
3. Give the second account a runtime directory (`/run/user/<uid>`). abox only
   trusts a helper socket inside it, and it exists only while the account has
   a session:
   ```bash
   sudo loginctl enable-linger aboxe2e
   ```
4. Give the second account the base image used by the suite:
   ```bash
   sudo -u aboxe2e -i abox base pull "${ABOX_E2E_BASE:-<default image>}"
   ```

Then run:

```bash
ABOX_E2E_SECOND_USER=aboxe2e go test -tags e2e ./e2e -run TestMultiUser -v -timeout 30m
```

## Paused-VM e2e (`TestPausedVM`)

This test is libvirt-only. It pauses the domain with `virsh suspend`, then checks
three things:

- disk commands (`export`, `snapshot add`) refuse while the VM is paused;
- `abox start` restores a filter daemon that died during the pause and
  resumes with egress still enforced;
- `abox doctor` is healthy afterwards.
