# Troubleshooting Guide

Common issues and how to resolve them.

## Diagnostic Commands

Start troubleshooting with these commands:

```bash
# Check all dependencies are installed
abox check-deps

# Check instance status
abox status dev

# Check DNS filter status
abox dns status dev

# View instance configuration
abox config view dev
```

### Automated Diagnostics

Run the built-in diagnostic tool for a comprehensive health check:

```bash
abox doctor dev

# Plain text output (no TUI)
abox doctor dev --plain
```

This checks: host configuration, required external tools (the same probes as `abox check-deps`, for the instance's backend), VM state, network, DNS/HTTP filter services, SSH connectivity, and in-VM network configuration — plus backend-specific health: host prerequisites (libvirtd, libvirt group, and /dev/kvm on Linux; pf anchor wiring on macOS), the host route to the instance's gateway (catches a VPN stealing the subnet mid-session on macOS), vfkit/vmnet-helper process consistency, privilege-helper setup and version, filter daemon PID/port consistency, an empty-allowlist advisory for actively-filtering instances, duplicate subnets across instances, your own orphaned libvirt domains and their networks, and the Tetragon monitor daemon.

The final Security phase grades egress enforcement for a running VM: whether the egress filter is defined (nwfilter on Linux, pf anchor on macOS) and whether the DNS redirect that forces guest traffic through the filters is live (kernel-verified iptables rules on Linux; marker-based on macOS, where the pass is annotated accordingly). These checks are skipped for stopped VMs — egress rules are applied at start and removed at stop — and report a warning rather than a failure when enforcement cannot be verified without an interactive privilege prompt. **A missing filter or dead DNS redirect fails `abox doctor` (non-zero exit); in earlier releases this was informational only.**

Results are graded pass (`✓`), fail (`✗`), or warn (`⚠`, advisory). `abox doctor` exits non-zero when any check fails; warnings do not affect the exit code. A cleanly stopped (or paused) instance is a warning, not a failure — doctor exits 0 for it, with the running-VM-only checks skipped; a crashed or undeterminable VM state fails.

## Common Issues

### Instance Won't Start

**Symptoms:**
- `abox start dev` fails
- Error about libvirt connection

**Possible causes:**

1. **libvirtd not running**
   ```bash
   sudo systemctl start libvirtd
   sudo systemctl enable libvirtd
   ```

2. **Not in libvirt group**
   ```bash
   sudo usermod -aG libvirt $USER
   # Log out and back in for group change to take effect
   ```

3. **virsh not accessible**
   ```bash
   abox check-deps
   # If virsh shows "missing", install libvirt-clients
   ```

4. **KVM not available**
   ```bash
   # Check if KVM is loaded
   lsmod | grep kvm

   # Check if virtualization is enabled
   lscpu | grep Virtualization
   ```

### VM Is Paused

**Symptoms:**
- `abox list` or `abox status` shows the instance as `paused`
- `abox ssh` fails with "instance is paused"

QEMU pauses a guest when a disk write fails, most often because the host disk is
full (`abox status` and `abox doctor` show the reason, e.g. `I/O error`).

- Free space on the filesystem holding the instance's disk
  (`abox status dev` shows the disk path), then run `abox start dev` to resume
  it. If it pauses again right away, the disk is still full.
- `abox stop dev` resumes the guest so it can shut down cleanly, and
  force-stops it if it cannot be resumed.
- `abox export`, `abox snapshot add`, and `abox snapshot revert` refuse a paused
  (or shutting-down) VM, because QEMU still holds the disk open; `abox prune`
  skips it.

The VMware backend does not report paused VMs.

### DNS Not Working

**Symptoms:**
- VM can't resolve any domains
- `dig` queries time out from inside VM

**Troubleshooting steps:**

1. **Check if DNS filter is running:**
   ```bash
   abox dns status dev
   ```
   If it shows "DNS filter is not running", restart the instance:
   ```bash
   abox restart dev
   ```
   **Tip:** Enable debug logging for more detail: `abox dns level dev debug`

2. **Test DNS from host:**
   ```bash
   # Find the DNS port
   abox config view dev | grep dns_port

   # Test directly
   dig @127.0.0.1 -p 5353 github.com
   ```

3. **Check iptables rules:**
   ```bash
   abox status dev | grep Bridge                       # the instance's abx-… bridge
   sudo iptables -t nat -S PREROUTING | grep -- '-i abx-'
   sudo iptables -S | grep ABOX              # filter table: accepts + default-deny
   sudo iptables -t mangle -S | grep ABOX    # mangle table: second copy of the default-deny
   ```

4. **Verify allowlist has entries:**
   ```bash
   abox allowlist list dev
   ```

### Domain Being Blocked

**Symptoms:**
- Specific domain returns NXDOMAIN
- Application fails to connect to a service

**Resolution:**

1. **Check if domain is allowlisted:**
   ```bash
   abox allowlist list dev | grep domain.com
   ```

2. **Add the domain:**
   ```bash
   abox allowlist add dev domain.com
   # Or with wildcard for all subdomains
   abox allowlist add dev "*.domain.com"
   ```

3. **Use profile mode to discover dependencies:**
   ```bash
   abox net filter dev passive
   # Run your application
   abox net profile dev show
   # Add discovered domains
   abox net filter dev active
   ```
   For the full profiling workflow, see [Filtering: Domain Profiling](filtering.md#domain-profiling).

4. **Check for related domains:**
   Some services use multiple domains. For example, GitHub uses:
   - github.com
   - githubusercontent.com
   - githubassets.com

### HTTP Proxy Not Working

**Symptoms:**
- HTTP/HTTPS requests fail from VM
- `curl` commands hang or return connection refused
- Applications can't reach web services

**Troubleshooting steps:**

1. **Check if HTTP filter is running:**
   ```bash
   abox http status dev
   ```
   If it shows "HTTP filter: not running", restart the instance:
   ```bash
   abox restart dev
   ```
   **Tip:** Enable debug logging for more detail: `abox http level dev debug`

2. **Verify proxy environment variables:**
   ```bash
   abox ssh dev -- 'echo $HTTP_PROXY'
   abox ssh dev -- 'echo $HTTPS_PROXY'
   ```
   These should show `http://<gateway>:<port>`.

3. **Test proxy connectivity:**
   ```bash
   # From inside the VM
   abox ssh dev -- 'curl -v --proxy $HTTP_PROXY https://github.com'
   ```

4. **Check if domain is allowlisted:**
   ```bash
   abox allowlist list dev | grep domain.com
   ```
   The HTTP proxy uses the same allowlist as DNS filtering.

5. **Check the guest clock:** TLS through the proxy fails with certificate
   "not yet valid" errors when the guest clock is more than 24 hours behind
   (e.g., after the host slept). See
   [Guest Clock Wrong After Host Sleep](#guest-clock-wrong-after-host-sleep).

### Guest Clock Wrong After Host Sleep

**Symptoms:**
- `apt-get update` fails with "Release file ... is not valid yet"
- HTTPS through the proxy fails with certificate "not yet valid" errors
- Short-lived tokens (OAuth/JWT) are rejected inside the VM
- File, commit, and log timestamps are in the past; `date -u` in the guest
  lags the host

**Cause:** Host sleep pauses the VM (notably on macOS, where
Virtualization.framework suspends it), stalling the guest's system clock.
Linux only reads the hardware RTC at boot, and the guest has no NTP path by
design, so the clock never catches up on its own.

**Fix:** abox installs an `abox-timesync` systemd timer in every guest via
cloud-init that resteps the system clock from the RTC (which keeps following
host time) within ~30 seconds whenever they diverge by more than 2 seconds.
Check it inside the guest:

```bash
abox ssh dev -- systemctl status abox-timesync.timer
abox ssh dev -- sudo journalctl -u abox-timesync
```

Instances started with an older abox version pick up the timer on their next
restart (cloud-init is regenerated on every start):

```bash
abox restart dev
```

### VM Is Not Reachable

The guest's IP is static (baked into cloud-init at create; `abox status dev` shows
it whenever the VM is running), so "no IP" is not the failure mode — the guest not
coming up on that IP is. `abox ssh dev` hangs when the guest hasn't finished booting
or its network didn't come up.

**Troubleshooting:**

1. **Wait for boot to complete:**
   New VMs need time to boot. Wait 30-60 seconds after starting.

2. **Check if VM is running:**
   ```bash
   virsh list --all | grep abox   # domains are named abox-<uid>-<name>
   ```

3. **Check network is active:**
   ```bash
   virsh net-list | grep abx-      # bridges are named abx-<hash(uid/name)>
   ```

4. **Restart the instance:**
   ```bash
   abox restart dev
   ```

5. **Check VM console for errors:**
   ```bash
   virsh console abox-$(id -u)-dev
   # Press Enter to see login prompt
   # Ctrl+] to exit
   ```

### SSH Refused or Host Key Changed After a Hard Stop

**Symptoms:**
- `abox ssh dev` fails with `Connection refused` on every start, after the
  instance was force-stopped (`abox stop --force`) or the host crashed shortly
  after its first boot
- or `abox ssh dev` fails with `REMOTE HOST IDENTIFICATION HAS CHANGED!`

**Cause:** The guest writes its SSH host keys on first boot. A hard power-off
before they reach disk leaves the key files present but empty, and sshd then
exits with "no hostkeys available". abox keeps keys stable across starts, so
cloud-init never regenerates a key file that exists.

**Fix:** abox repairs this automatically on the next start: a cloud-init
`bootcmd` replaces empty host keys and restarts sshd. Instances started with an
older abox pick the repair up on their next start:

```bash
abox restart dev
```

The repaired guest has a **new** host key. If you had connected to the
instance before the crash, ssh refuses the new key with `REMOTE HOST
IDENTIFICATION HAS CHANGED!`. Since you know why the key changed, clear the
instance's pinned key and connect again:

```bash
rm ~/.local/share/abox/instances/dev/known_hosts
abox ssh dev
```

### Guest Unreachable After a Hard Stop (AlmaLinux / RHEL)

**Symptoms:** after `abox stop --force` (or a host crash) shortly after an
instance's **first** boot, the next `abox start` reports `not yet reachable`,
`abox ssh` fails with `No route to host`, and a graceful `abox stop` times out.
The guest is in an emergency shell; its console shows
`XFS (vda4): log mount/recovery failed: error -117`.

**Cause:** on first boot cloud-init grows the root filesystem to the disk size.
Until XFS writes the grown superblock back, the change exists only in its
journal, and the RHEL 8/9 kernels cannot replay that journal after a power-off.
abox flushes the root filesystem at the start of cloud-init's final stage and
syncs every first-boot write at its end, so only a hard stop before the
instance's first boot finishes (typically its first half-minute) can hit this
or the related symptom of cloud-init crashing on later boots with
`ssl.SSLError: [X509] no certificate or crl found` (an emptied CA bundle).

**Fix:** let first boot finish before force-stopping a new instance (a plain
`abox stop` is always safe). An instance already in this state cannot mount its
root disk; recreate it, or restore a snapshot taken before the hard stop:

```bash
abox remove --force dev && abox create dev ...
```

### Permission Denied Errors

**Symptoms:**
- "Permission denied" when running abox commands
- pkexec password prompts

**Resolution:**

1. **Add user to libvirt group:**
   ```bash
   sudo usermod -aG libvirt $USER
   newgrp libvirt  # Apply immediately, or log out/in
   ```
   For verification steps, see [Requirements: libvirt Group Membership](requirements.md#libvirt-group-membership).

2. **If using pkexec, configure polkit** — see [Requirements: Polkit Configuration](requirements.md#polkit-configuration-optional).

### Base Image Not Found

**Symptoms:**
- `abox create dev` fails with "base image not found"

**Resolution:**

1. **List available images:**
   ```bash
   abox base list
   ```

2. **Pull the required image:**
   ```bash
   abox base pull ubuntu-24.04
   ```

3. **Check image directory:**
   ```bash
   ls -la ~/.local/share/abox/base/
   ```

### Network Conflict

**Symptoms:**
- "Network already exists" errors
- Subnet conflicts with existing networks

**Resolution:**

1. **Use a custom subnet:**
   ```bash
   abox create dev --subnet 10.10.50.0/24
   ```

2. **Clean up orphaned networks:** `abox doctor` lists your orphaned domains
   (`abox-<uid>-<name>`) and their networks, with the exact cleanup commands.
   It never names another user's objects, so it can't find an orphaned network
   whose domain is already gone; look for it manually:
   ```bash
   virsh net-list --all
   virsh net-destroy <bridge>     # the instance's bridge from its config.yaml
   virsh net-undefine <bridge>
   ```

3. **VPN / host route claims the VM subnet (macOS):** if the VM boots and guest
   egress works (the DNS/HTTP filter logs show traffic) but host-to-guest `ssh`
   and `mount` time out, a host route — usually a VPN — likely owns the VM's `/24`.
   abox skips host-routed subnets when it auto-allocates, but an explicit
   `--subnet` (or a VPN that connects after `create`) can still collide. Confirm
   and pick a clear subnet:
   ```bash
   route -n get 192.168.128.1      # a VPN owns this /24 iff mask: is 255.255.255.0
                                   # or narrower (or absent: host route); broader
                                   # masks (128.0.0.0, 255.255.0.0) are harmless
   netstat -rn | grep 192.168.128
   abox create dev --subnet 192.168.211.0/24   # or disconnect the VPN
   ```

### Mount Command Fails

**Symptoms:**
- `abox mount add dev ~/mnt` fails
- SSHFS errors

**Resolution:**

1. **Install SSHFS:**
   ```bash
   # Debian/Ubuntu
   sudo apt install sshfs fuse3

   # Fedora
   sudo dnf install sshfs fuse3
   ```

2. **Create mount point:**
   ```bash
   mkdir -p ~/mnt/dev
   ```

3. **Check FUSE permissions:**
   ```bash
   # User should be in fuse group or have access to /dev/fuse
   ls -l /dev/fuse
   ```

4. **Unmount stale mounts:**
   ```bash
   fusermount -u ~/mnt/dev
   # Or force unmount
   sudo umount -l ~/mnt/dev
   ```

### Provision Script Fails

**Symptoms:**
- `abox provision dev` fails partway through
- Packages fail to install

**Resolution:**

1. **Read the full script output:** every run is appended to
   `~/.local/share/abox/instances/dev/logs/provision.log`. When `abox up` fails in an
   interactive terminal, the TUI stays open so you can scroll the output panel (↑/↓ or j/k,
   PgUp/PgDn, g/G); press `q`, `Esc`, or `Enter` to exit. Set `ABOX_TUI_HOLD=0` (or `CI`)
   to exit immediately instead.
   ```bash
   less -R ~/.local/share/abox/instances/dev/logs/provision.log
   ```

2. **Run in passive mode (allows all traffic):**
   ```bash
   abox net filter dev passive
   abox provision dev -s script.sh
   abox net filter dev active
   ```

3. **Add required allowlist entries first:**
   ```bash
   abox allowlist add dev "*.ubuntu.com"
   abox allowlist add dev "*.debian.org"
   ```

4. **SSH in and debug manually:**
   ```bash
   abox ssh dev
   # Run script commands one by one
   ```

### Monitor Captures No Events

**Symptoms:**
- `abox monitor logs <name>` is empty even though Tetragon is running in the VM
- `abox monitor status <name>` shows `Virtio connection: NOT connected` with a
  `permission denied` last connect error, and `Events logged: 0`
- `abox monitor logs <name> --service` shows the daemon warning
  `cannot connect to monitor socket: permission denied` with the owning group and fix

**Cause:**

libvirt creates the monitor virtio-serial socket
(`~/.local/share/abox/instances/<name>/monitor.sock`) owned by qemu's group (e.g.
`libvirt-qemu:kvm`, mode `0775`). The monitor daemon runs as your user; if you are not
a member of the socket's owning group, `connect()` fails with `permission denied` and
the daemon retries silently, so no events are logged. (The `<permissions>` element abox
emits in the domain XML is best-effort and is ignored for chardev sockets on most
libvirt versions, which is why group membership is required.)

**Resolution:**

1. Find the socket's group and confirm you're not in it:
   ```bash
   ls -l ~/.local/share/abox/instances/<name>/monitor.sock   # 4th column = group
   id                                                          # your groups
   ```
2. Add yourself to that group and start a **new login session** (a fresh shell is not
   enough — the daemon inherits the login session's groups):
   ```bash
   sudo usermod -aG kvm "$USER"   # use the group from step 1
   ```
3. Restart the instance (`abox stop <name> && abox start <name>`) and confirm:
   ```bash
   abox monitor status <name>     # Virtio connection: connected; Events logged > 0
   ```

`abox start` prints a warning naming the exact group when it detects this. (libvirt
backend only; the macOS/vfkit backend does not support monitoring.)

### No Runtime Directory (headless / non-systemd sessions)

abox keeps its daemon sockets and PID files in the per-user runtime directory
(`XDG_RUNTIME_DIR`, else `/run/user/<uid>`). When neither exists — common in
containers, cron jobs, or non-systemd sessions — it uses `$TMPDIR` itself when
that directory is private to the user (the macOS default), and otherwise falls
back to a private per-user directory `$TMPDIR/abox-<uid>` (mode 0700). If another user squatted
that name (a symlink, or a directory they own), abox refuses to start daemons
there rather than sharing socket paths (path-only commands such as `abox list`
keep working). Set `XDG_RUNTIME_DIR` to a directory you own:

```bash
export XDG_RUNTIME_DIR=$HOME/.run && mkdir -p -m 700 "$XDG_RUNTIME_DIR"
```

(Removing the squatted entry also works, but under a sticky-bit `/tmp` only its
owner or root can delete it.)

### Pre-v0.11 Instances (libvirt)

libvirt instances created by abox v0.10.x and earlier use shared, name-only
libvirt names (`abox-<name>`). v0.11 uses per-user names (see
[Security Model](security.md#multi-user-hosts)) and does not rename old
instances in place: `abox start`, `stop`, `ssh` and the other commands refuse
them, and `abox list` shows them as `legacy`. Salvage one with export, remove,
and import — no older abox is needed:

```bash
virsh -c qemu:///system shutdown abox-dev   # only if its VM is still running
abox config view dev                        # note settings to re-apply later
abox export dev                             # writes dev.abox.tar.gz
abox remove dev
abox import dev.abox.tar.gz
```

Things to know before exporting:

- **Snapshots are not carried over.** Export copies the disk's current state.
  To keep a snapshot's state, revert to it first with
  `virsh -c qemu:///system snapshot-revert abox-dev <snapshot>`.
- **Settings are not carried over.** Import restores the disk, SSH keys,
  allowlist, CPUs, and memory, but not the DNS upstream, filter options, the
  monitor, mounts, or forwards. Re-apply them after importing (for example
  `abox config edit --upstream`, `abox mount`, `abox forward`).
- **Instances untouched since v0.9** still on the root-owned
  `/var/lib/libvirt/images/abox/instances` storage cannot be exported by v0.11:
  run `abox migrate <name>` with abox v0.10.x first.

`abox remove` on a pre-v0.11 instance deletes its own data and its VM (only
after verifying the VM uses this instance's disk). Its network, nwfilter, and
host firewall rules use names any user could derive, so it leaves them in place
and prints the commands to remove them. They are inert once the instance is
gone — v0.11 never creates bridges under the old names — so cleaning them up
is optional:

```bash
virsh -c qemu:///system net-destroy abox-dev && virsh -c qemu:///system net-undefine abox-dev
virsh -c qemu:///system nwfilter-undefine abox-dev-traffic
# firewall chains: the exact names are printed by `abox remove`
sudo iptables -S | grep ABOX
sudo iptables -t nat -S PREROUTING | grep -- '-i abox-dev '
```

**macOS:** vfkit instance names did not change, so v0.10 instances keep
working. A pf anchor left by a v0.10 VM that was running during the upgrade
(`abox/<name>` instead of `abox/u<uid>_<name>`) can block the instance's next
start with "subnet ... is already governed by pf anchor". Stop the instance, or
flush the anchor with `sudo pfctl -a abox/<name> -F all`, then start again.

## Log Locations

Instance data is stored at `~/.local/share/abox/instances/<name>/`.

Key logs for troubleshooting:

| File | Content |
|------|---------|
| `logs/dns.log` | DNS allow/block decisions |
| `logs/http.log` | HTTP allow/block decisions |
| `logs/monitor.log` | Tetragon events (when enabled) |
| `logs/keys.log` | TLS session keys for `abox tap` decryption |
| `logs/provision.log` | Provision script output (appended per run) |
| `logs/*-service.log` | Daemon stderr logs |

**Log rotation:** Log files are automatically rotated at 10MB with 3 backups kept (e.g., `dns.log`, `dns.log.1`, `dns.log.2`, `dns.log.3`).

### Filtering Logs with `--jq`

Use `--jq` to filter JSON log output with jq expressions:

```bash
# Show only blocked DNS queries
abox dns logs dev --jq 'select(.action == "blocked")'

# Extract just the queried domain names
abox dns logs dev --jq '.query'

# Show HTTP requests to a specific domain
abox http logs dev --jq 'select(.host | test("github"))'

# Show monitor events of a specific type
abox monitor logs dev --jq 'select(.event_type == "exec")'
```

The `--jq` flag works with `abox dns logs`, `abox http logs`, and `abox monitor logs`. Non-JSON lines (such as log preamble) pass through unchanged.

### Advanced Debugging

The filter daemons can be run manually for debugging:

```bash
# Run DNS filter manually (bypasses normal daemon management)
abox dns serve dev

# Run HTTP filter manually
abox http serve dev

# Run monitor daemon manually
abox monitor serve dev
```

These commands run the filter in the foreground with direct log output, useful for diagnosing startup failures.

### Profiling Performance

Slow operations (notably `export`/`import`, which flatten and archive the full disk) can be measured with
three opt-in environment variables. All are no-ops when unset, so normal runs are unaffected.

```bash
# Per-operation wall-clock timings, printed to stderr (e.g. "abox: export:disk took 3m12s").
# Best for time spent in subprocesses like qemu-img, which a CPU profile cannot see.
ABOX_TIMINGS=1 abox export dev /tmp/dev.abox.tar.gz

# Whole-process CPU profile — pinpoints in-process hot spots (gzip, tar, io.Copy).
ABOX_CPUPROFILE=/tmp/cpu.prof abox export dev /tmp/dev.abox.tar.gz
go tool pprof ./abox /tmp/cpu.prof        # then: top, list <func>, web

# Whole-process execution trace.
ABOX_TRACE=/tmp/trace.out abox export dev /tmp/dev.abox.tar.gz
go tool trace /tmp/trace.out
```

Because `qemu-img convert` runs as a subprocess, its cost shows up only in `ABOX_TIMINGS`, while
`ABOX_CPUPROFILE` attributes the in-process archiving work — use them together.

### System Logs
```bash
# libvirt logs
journalctl -u libvirtd

# Audit events (all privileged operations) — Linux
journalctl -t abox

# Audit events — macOS (unified log; --info is required)
log show --predicate 'process == "logger" && eventMessage BEGINSWITH "abox"' --info   # recent, best-effort
log stream --predicate 'process == "logger" && eventMessage BEGINSWITH "abox"' --info   # live (reliable)

# Check for VM errors
virsh dominfo abox-$(id -u)-dev
virsh dumpxml abox-$(id -u)-dev
```

The abox audit log records: instance create, start, stop, remove, import, export,
SSH access, SCP transfers, provision runs, mount/unmount, and filter mode changes.
On Linux it goes to syslog (`journalctl -t abox`), a durable root-owned trail. On
macOS it goes to the system unified log via `logger`, which keeps events out of a
user-writable `$HOME` file. Note a current macOS limitation: the CLI writes at
os_log INFO level, so events land in the in-memory buffer and are not guaranteed to
persist to the on-disk store — they can age out under load or across a reboot, and
`log show` may miss older events. For reliable capture use `log stream` (above)
from the start of a session. A fully durable macOS trail is planned. `abox logs`
prints the exact read-back command for your platform.

## Getting Help

If you can't resolve an issue:

1. **Check existing issues:** https://github.com/sandialabs/abox/issues

2. **Gather diagnostic info:**
   ```bash
   abox check-deps
   abox status <name>
   abox dns status <name>
   virsh list --all
   virsh net-list --all
   ```

3. **File a new issue** with:
   - What you were trying to do
   - The exact error message
   - Output from diagnostic commands
   - Your OS version (`uname -a`, `cat /etc/os-release`)

## See Also

- [System Requirements](requirements.md) - Supported platforms and dependencies
- [Filtering](filtering.md) - DNS and HTTP proxy filtering details
- [Privilege Helper](privilege-helper.md) - Passwordless privilege escalation
