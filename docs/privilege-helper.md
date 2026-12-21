# Privilege Helper

abox requires root privileges for two host-side jobs:

1. **Egress enforcement** — installing the iptables DNS REDIRECT, the INPUT accepts
   for the per-instance dnsfilter/httpfilter ports, and the default-deny for
   everything else arriving from the instance's bridge.
2. **Disk storage root** — the ONE privileged step disk handling needs:
   provisioning the caller's per-user storage root
   (`/var/lib/libvirt/images/abox/<uid>`), owned by the caller and setgid to the
   QEMU runtime group. Every image the caller then creates underneath inherits
   that group, so the VM process (libvirt-qemu/qemu) reads them by group
   membership — **no ACLs and no `$HOME` traversal**. All per-instance disk
   operations (create/copy/import/qemu-img) run unprivileged.

By default abox spawns a privilege helper process via `sudo` or `pkexec`, which
prompts for a password.

On macOS the helper instead exposes a separate pfctl-only `Pf` service (the
egress enforcement mechanism there is a pf anchor, not iptables); see
[docs/macos.md](macos.md). The `Egress` service described below is the Linux path.

The helper exposes a minimal `Egress` gRPC service — 6 RPCs total:

| RPC | Purpose |
|-----|---------|
| `EnsureStorageRoot` | provision the caller's per-user disk storage root AND its `instances`/`base` subdirectories (each owned by the caller, setgid to the QEMU group), idempotent; an existing subdirectory must already be owned by the caller, or the helper refuses it. The helper derives the caller from the socket peer uid and creates only `<parent>/<uid>` (and the two subdirs under it) — never an arbitrary path — or, for a [custom storage location](#custom-storage-location), group-shares a directory the caller already owns. The `regroup` request field (formerly used by `abox migrate`, removed in v0.11) is refused. |
| `Apply`    | install the DNS REDIRECT (nat table), the INPUT accepts and INPUT/FORWARD default-deny (filter table), and a second copy of the default-deny in the mangle table, for a bridge (idempotent). The mangle copy is evaluated before the filter table, so it holds whatever other programs put in filter `INPUT`/`FORWARD` |
| `Remove`   | flush abox's egress rules for a bridge — scoped to abox's own ports so unrelated rules survive (idempotent) |
| `Verify`   | report whether every rule `Apply` installs is present |
| `Ping`     | health check (no auth required) |
| `Shutdown` | graceful helper shutdown |

Egress operations are **ownership-checked**: host iptables is global, so the
helper refuses to touch a bridge the caller does not own. Each request carries
the instance name; the helper recomputes the caller's bridge from its socket
peer uid (SO_PEERCRED — never from request contents) plus that name and
requires an exact match, the same "allowlist of one" model `EnsureStorageRoot`
uses for storage paths. The name-only bridges of libvirt instances created by
abox v0.10 or earlier cannot be ownership-verified, so every operation on them
is refused (see [Troubleshooting](troubleshooting.md#pre-v011-instances-libvirt)).
VMware `vmnetN` interfaces
(shared VMware infrastructure, experimental backend) are allowed with an audit
record. Because the request field is new, **abox and abox-helper must be
upgraded together**: an old abox sends no instance name, which a new helper
refuses with a version-mismatch error.

## Disk storage ownership

The per-user storage root is created **once** by the privileged helper
(root-owned shared parent `/var/lib/libvirt/images/abox`, then the per-user
`<uid>` subdir, AND its `instances`/`base` subdirectories, each owned by the
caller and setgid `2750` to the resolved QEMU group). The QEMU group is
resolved from, in order: an uncommented `group = "..."` in
`/etc/libvirt/qemu.conf`, the QEMU runtime user's primary group, then the
known names (`libvirt-qemu`, `qemu`, `kvm`). If it resolves via the broad `kvm`
fallback the helper emits a warning — the storage tree, including each
instance's writable disk, would then be group-readable **and group-writable**
by every `kvm` member (not just read, since the disk is `0660` — see below),
so pin the exact group with `group = "..."` in `qemu.conf`.

**Every setgid directory in this tree is provisioned by the privileged
helper, never by the unprivileged client.** On Linux, `chmod(2)` silently
clears the setgid bit whenever the calling process is not a member of the
target group — even when the bit is already set and the call is a no-op
"reassert". The calling user is never a member of the QEMU group, so any
unprivileged chmod touching one of these directories would corrupt its
setgid bit (and, from then on, every file subsequently created inside it
would silently fall back to the caller's own primary group instead of the
QEMU group — the writable disk included). The unprivileged client therefore
never chmods a directory in this tree; it relies purely on `mkdir(2)`'s
unconditional inheritance of the setgid bit and group from an already-setgid
parent, which requires no privilege. (This was the actual cause of a past
regression where `virsh start` failed with "Cannot access storage file ...
Permission denied" despite the disk's mode looking correct — the directory
housing it had silently lost its setgid bit to an unprivileged reassert
chmod, so the disk inherited the caller's own group instead of the QEMU
group.)

The writable disk is mode `0660` (owner-rw, group-**read-write**); read-only
sources (the base backing file, cloud-init ISO) are `0640` (group-**read**);
directories are `2750` (setgid). The disk needs group-write unconditionally,
regardless of `dynamic_ownership`: libvirt's own pre-start accessibility check
(what `virsh start` reports as "Cannot access storage file ... (as uid:X,
gid:Y): Permission denied" on failure) runs against the file's owner/mode
*before* `dynamic_ownership` chowns it to the QEMU runtime user, so at that
point only the group bits apply — and the writable layer needs W_OK.

## Custom storage location

By default disks live under `/var/lib/libvirt/images/abox/<uid>`. To put them
elsewhere (e.g. a larger `/scratch` volume), set `storage_dir` in your global
config, `~/.config/abox/config.yaml` (honors `XDG_CONFIG_HOME`):

```yaml
version: 1
storage_dir: /scratch/me/abox
```

No admin configuration is needed. The setting applies to instances created
afterwards; existing instances keep the `storage_dir` recorded in their own
`config.yaml`. If a backup restore or a copy that drops group ownership strips
the QEMU group from disks, fix it yourself (e.g. copy the files back into the setgid directory, or
`chgrp`/`chmod g+r` them). The directory must not overlap abox's data directory
(`~/.local/share/abox`, honors `XDG_DATA_HOME`), and must not itself be a
symlink (the helper opens it without following symlinks; use the resolved
path).

abox creates the directory as you if it is missing — but not its parent, which
must already exist with search permission the QEMU process can use (see the
traversal check below) — then asks the helper to group-share it. For a path other than the default root, `EnsureStorageRoot`:

- accepts only an absolute, clean path outside `/var/lib/libvirt/images/abox`
  (and never `/`), and refuses `regroup`;
- opens the directory `O_NOFOLLOW|O_DIRECTORY` and requires it to be **owned by
  the caller** (the socket peer uid) — it never changes the owner and never
  touches a directory you don't own;
- sets its group to the QEMU group and mode `2750`, and provisions
  `instances`/`base` the same way (relative to the opened directory, refusing
  symlinks or directories owned by anyone else);
- checks that the QEMU process can traverse every parent directory (search
  permission for others, or for the QEMU group; directories with a POSIX ACL
  are accepted as-is) and fails with the blocking directory otherwise, e.g.
  `chmod o+x /scratch/me`.

This grants you nothing you couldn't do yourself as a member of the QEMU
group: files created beneath inherit the group but never the setgid bit (the
kernel strips it for non-members), and QEMU only reads the disks named in your
own VM definitions.

The directory must be on a local filesystem that supports POSIX ownership and
setgid directories (ext4, xfs, …). On SELinux hosts where libvirt's automatic
relabeling is disabled, an admin must label it, e.g.
`semanage fcontext -a -t virt_image_t '/scratch/me/abox(/.*)?' && restorecon -R /scratch/me/abox`.
On Ubuntu, AppArmor's `virt-aa-helper` adds each domain's disk paths to its
profile automatically.

> **UFW removed.** Earlier versions used `ufw allow in on <bridge>` to open the
> bridge. The helper now installs scoped iptables INPUT accepts for exactly the
> dnsfilter and httpfilter ports instead, so it works on default-DROP hosts
> without ufw and never depends on `ufw`. **Upgrade note:** instances created by
> an older abox while ufw was active left a `ufw allow in on <bridge>` rule that
> the new code no longer removes; remove it manually with
> `sudo ufw delete allow in on <bridge>` if desired.
>
> The helper still runs setuid-root; scoping it to `CAP_NET_ADMIN` is a planned
> follow-up.

For automated/headless workflows, there are two ways to eliminate password prompts.

## Option 1: Setuid Helper (Recommended)

The `abox-helper` binary is a minimal setuid root binary that can be installed to allow members of the `abox` group to perform privileged operations without sudo prompts.

### Installation

**From source:**

```bash
make build-helper
make install-helper  # Creates abox group, installs with setuid
```

**From a deb or rpm package:**

The package postinst script automatically creates the `abox` group and sets up
the setuid binary at `/usr/bin/abox-helper`.

Use one install method, not both. If `/usr/local/bin/abox-helper` from an earlier
`make install-helper` is still present, it takes precedence over the packaged
`/usr/bin/abox-helper` (see [Detection priority](#detection-priority)), and a
stale copy fails the [version check](#version-check). Remove it with
`sudo rm /usr/local/bin/abox-helper` when switching to packages.

### Setup

Add your user to the `abox` group:

```bash
sudo usermod -aG abox $USER
newgrp abox  # Apply group membership in current shell
```

### How it works

The setuid helper binary is installed at `/usr/local/bin/abox-helper` (or `/usr/bin/abox-helper` from packages) with these permissions:

```
-rwsr-x--- root abox /usr/local/bin/abox-helper
```

When abox detects this binary, it spawns it directly instead of using sudo/pkexec. The helper performs extensive security hardening at startup:

1. Clears the environment and sets a safe PATH
2. Closes all inherited file descriptors
3. Ensures stdin/stdout/stderr are open (prevents fd-reuse attacks)
4. Disables core dumps
5. Verifies the caller is in the `abox` group
6. Verifies it is running as a setuid invocation (not directly as root)

The helper then starts the same gRPC privilege server used by the sudo/pkexec path, with identical token authentication, UID checking, and input validation.

### Audit trail

All privileged operations are logged to syslog:

```bash
journalctl -t abox
```

Each log entry includes the RPC method called and the result (success/error).

### Detection priority

abox checks for privilege escalation methods in this order:

1. **External helper** (`ABOX_PRIVILEGE_SOCKET` + `ABOX_PRIVILEGE_TOKEN` env vars) - for e2e tests
2. **Setuid helper** - checks `/usr/local/bin/abox-helper`, then `/usr/bin/abox-helper`; the first usable one wins
3. **sudo/pkexec** - interactive password prompt

> **Security note (external helper mode).** `ABOX_PRIVILEGE_TOKEN` passed as an
> environment variable is readable by any same-UID process via
> `/proc/<pid>/environ` for the lifetime of the abox process, and may be captured
> by shell history or session logs. This is the weaker configuration and is
> intended for e2e/CI use. The normal spawn path pipes the token to the helper
> over stdin, keeping it out of the environment and `/proc`. When you must use
> external-helper mode, set the env vars only in a trusted, short-lived shell and
> do not persist them.

### Version check

On connect, abox asks the helper for its build version and commit and compares
them with its own. A leading `v` is ignored, and either commit may be an
abbreviation of the other, so a goreleaser build (`0.10.1`, full commit) matches
a `make` build of the same tag (`v0.10.1`, short commit).

- **Release CLI** (a clean tagged version such as `v0.10.1` or `v0.11.0-rc.1`):
  any mismatch is a hard error, including a helper that is a development build.
  This catches a stale setuid helper left behind after upgrading the CLI, or a
  leftover dev build from an earlier `make install-helper`. The error names
  the helper binary that was used: reinstall a `/usr/local/bin` copy from the
  same checkout as the CLI (or `sudo rm` it to fall through to a packaged
  `/usr/bin` helper), and upgrade a packaged one with your package manager.
- **Development CLI** (untagged or dirty `git describe` output, e.g.
  `v0.10.0-3-gabc1234-dirty`): a mismatch prints a warning and continues, so
  you don't have to reinstall the helper after every commit. Reinstall it when
  the warning appears after changes to the helper or its protocol.

This applies to the external helper (`ABOX_PRIVILEGE_SOCKET`) too.

### Uninstalling

Installed from source:

```bash
sudo rm /usr/local/bin/abox-helper
sudo groupdel abox  # Optional: remove the group
```

Installed from a package, remove the package (`sudo apt remove abox` or
`sudo dnf remove abox`); it owns `/usr/bin/abox-helper`.

## Option 2: sudoers.d NOPASSWD

If you prefer not to use a setuid binary, you can configure sudoers to allow password-free execution of the abox privilege helper.

Create `/etc/sudoers.d/abox`:

```
# Allow members of the abox group to run the abox privilege helper without a password.
# The privilege-helper subcommand is an internal command that starts a gRPC server
# on a Unix socket; all actual operations are validated by the helper.
%abox ALL=(root) NOPASSWD: /usr/local/bin/abox privilege-helper *
%abox ALL=(root) NOPASSWD: /usr/bin/abox privilege-helper *
```

Then add your user to the `abox` group:

```bash
sudo groupadd --system abox
sudo usermod -aG abox $USER
```

**Note:** The sudoers approach relies on sudo's own audit logging. The setuid helper provides its own syslog audit trail.

## Security Comparison

| Property | Setuid helper | sudoers NOPASSWD |
|----------|--------------|------------------|
| Password prompt | No | No |
| Headless/automated | Yes | Yes |
| System configuration | Group only | sudoers file |
| Audit trail | syslog (self) | sudo logs |
| Attack surface | setuid exec transition | sudo configuration |
| Environment sanitization | Built-in | sudo's env_reset |
| Binary update | Retains setuid | No action needed |

Both approaches use the same underlying gRPC privilege server with identical input validation, token authentication, and UID checking. The security boundary (validation of all privileged operations) is the same regardless of how the helper process is started.

## See Also

- [Security Design](security.md) - abox's security model
- [Troubleshooting](troubleshooting.md) - Common issues and solutions
