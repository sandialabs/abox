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

## Tests that share a VM (`TestRunningVM`)

Booting a VM is most of what a short test costs, so the tests that need only
a default instance that is running are subtests of `TestRunningVM` and share
one. Between subtests the filter mode, allowlist, mounts and port forwards
are put back the way they were at boot. After a subtest fails, the instance
is replaced before the next one runs.

```bash
go test -tags e2e ./e2e -run 'TestRunningVM/DNSBlocking' -v   # one of them
```

A new test goes in the `runningVMTests` table in `running_vm_test.go` if it
never stops the instance and leaves nothing that the reset does not undo.
Otherwise make it a top-level test and boot its own instance with
`bootInstance`. Commands that must refuse a stopped instance are checked in
`TestRequiresRunning`, which creates an instance and never starts it.

## Nested-host tests (`TestNestedHost`)

`TestNestedHost` runs abox on a disposable machine, so tests can do things
that do not belong on the machine running the suite: create accounts, install
the setuid helper, rewrite the firewall. It:

1. boots an ordinary abox VM from the configured base image;
2. runs `abox check-deps` there while it is still a bare machine, which must
   fail and name what is missing;
3. turns it into a libvirt host with a provision script;
4. copies in `abox`, `abox-helper` and a static build of this test package;
5. runs the `TestInGuest*` tests inside it, in two phases (below).

The base image is therefore the **host** distribution for the abox under test,
which the rest of the matrix (it only varies the guest image) does not cover.

Instances created inside the VM start from a blank disk under QEMU software
emulation with `abox start --no-wait` and never boot, so the outer VM needs no
nested virtualization and each start takes seconds. The price is that nothing
is probed from inside a guest: that a guest behind these rules is confined is
covered by the single-user tests in `security_test.go`.

```bash
go test -tags e2e ./e2e -run '^TestNestedHost$' -v -timeout 45m
```

Requirements are those of the other booted-guest tests (KVM, a base image),
plus network access to the distribution's package mirrors (the test adds them
to the outer VM's allowlist) and `go` on `PATH` to build the guest binaries.

### Phase 1: ordinary in-guest tests

Every test checks, when it ends, that it left no firewall rule or libvirt
object behind, so a leftover is blamed on the test that made it.

| Test | Checks |
|---|---|
| `TestInGuestHostSmoke` | check-deps passes; create, start, doctor, stop, remove; nothing left behind |
| `TestInGuestExportAfterRun` | an instance that has been started can still be exported and re-imported |
| `TestInGuestMultiUser` | two accounts' same-named instances: distinct resources, private data, one's teardown does not disturb the other |
| `TestInGuestSubnetConflict` | another user holds the subnet when a network is recreated: auto-allocated subnets move, user-chosen ones refuse |
| `TestInGuestSetuidHelper` | the setuid `abox-helper`: a group member with no sudo runs a full lifecycle, a non-member cannot, hostile `--socket` paths and direct root are refused |
| `TestInGuestHelperPeerUID` | a helper on a world-reachable socket answers only the uid it was started for |
| `TestInGuestHelperLeak` | three users' helpers applying and removing rules at once leave consistent tables and nothing behind |
| `TestInGuestLegacySalvage` | a pre-v0.11 instance: shown as legacy, refused, not removable while running or by another user, and export/remove with working cleanup commands |
| `TestInGuestForeignInstanceDir` | an instance directory copied from another user cannot operate or harm the original; list and prune stay per-user |

Limits worth knowing:

- `TestInGuestSubnetConflict` forces the conflict instead of racing for it. A
  test that starts several creates at once would pass almost every run whether
  or not the handling works.
- `TestInGuestHelperLeak` shows concurrent helpers did not trample each other
  in one run. It does not show they cannot.
- `abox import` does not carry over the domain template these tests use to run
  without KVM, so after an import they stop at "libvirt refused the KVM
  domain" and check only that import cleaned up.

### Phase 2: destructive in-guest tests

These run only with `ABOX_E2E_DESTRUCTIVE=1`, which `TestNestedHost` sets for
a second run in the same VM once phase 1 has passed. They run least invasive
first and stop at the first failure.

| Test | Does |
|---|---|
| `TestInGuestDestructiveFirewallDrift` | flushes INPUT and the nft ruleset: doctor must notice and `abox start` must repair. Restarts libvirtd, inserts an accept-all above abox's jumps, enables and reloads UFW: a stand-in guest (a network namespace on the bridge) must still be unable to reach the host's sshd (over IPv6 too, where the bridge has an IPv6 address) or an address beyond the host, with no repair. With the ruleset flushed all of those are reachable, which is the control |
| `TestInGuestDestructiveIPTablesVariants` | ip6tables missing with IPv6 live (must fail closed) and disabled (must proceed); iptables-legacy |

Three subtests may skip without failing the run (`inGuestOptionalSubtests` in
`nested_test.go`): `ufw` (which the provision script installs on apt hosts
only) and `iptables-legacy`, where the host lacks them, and
`ip6tables-missing/ipv6-disabled`, where the kernel keeps its IPv6 addresses
after being told to disable IPv6. `TestNestedHost` logs each as `NOT RUN in the
guest`. Any
other subtest that skips fails the run, so a check cannot stop running
unnoticed; in particular the IPv6 fail-closed cases need a live IPv6 stack in
the VM.

### Supported host distributions

`TestNestedHost` passes both phases, as part of the full suite, with these
base images as the host:

- **Debian 13, Ubuntu 22.04, 24.04 and 26.04**: every destructive subtest
  runs.
- **AlmaLinux 8, 9 and 10**: the `ufw` and `iptables-legacy` subtests do not
  run (not installed).

Ubuntu 20.04 is not covered.

On a host where iptables cannot load its extensions and
`kernel-modules-extra` for the running kernel is not in the repositories (the
AlmaLinux 10 image), the provision script installs the current `kernel` with
`kernel-modules-extra`, and `TestNestedHost` reboots the VM and runs the
script again.

The tests stop the privilege helpers they start through the helper's
`Shutdown` RPC, or as root where only another account may connect, not by
signalling `sudo`, which does not pass the signal on everywhere. The in-guest
run writes its output to a file in the VM, and `TestNestedHost` fails if a
helper is still running afterwards.

Failure diagnostics list the host firewall with `sudo -n`. Where sudo asks for
a password that prints one line saying so; run the matrix with
`--sudo-keepalive` to include it. Anything on that terminal can then use sudo
without a password for the whole run and until sudo's own cache expires
afterwards; `sudo -k` ends it sooner.

Still unverified: Debian cloud kernels lacking `vhost_net` or `br_netfilter`.

### How the in-guest tests are kept off other machines

The `TestInGuest*` tests create accounts, install a setuid binary and (phase
2) flush the firewall. They run only when both of these hold:

- the environment has `ABOX_E2E_NESTED_GUEST=1` (and `ABOX_E2E_DESTRUCTIVE=1`
  for phase 2), which `TestNestedHost` sets on the command it runs in the VM;
- the machine has the marker file `/etc/abox-e2e-disposable-machine`, which
  `TestNestedHost` creates in the VM.

Neither is meant to be set up by hand. With the variable set on a machine that
has no marker, the tests fail without doing anything. To run them, run
`TestNestedHost`.

## Cross-user helper refusal (`TestHelperCrossUserRefusal`)

Sends the privilege helper requests that the abox CLI never would: egress
operations on another uid's bridge, on pre-v0.11 name-only bridges and with no
instance name; a wrong token; and storage-root requests for another uid's
root, with `regroup`, and for a directory the caller does not own. Each must
be refused for the expected reason, and a positive control checks the same
connection is otherwise accepted.

It runs in every e2e run and needs no VM, base image, libvirt or
second account, only the shared helper the suite already starts.

## Paused-VM e2e (`TestPausedVM`)

This test is libvirt-only. It pauses the domain with `virsh suspend`, then checks
three things:

- disk commands (`export`, `snapshot add`) refuse while the VM is paused;
- `abox start` restores a filter daemon that died during the pause and
  resumes with egress still enforced;
- `abox doctor` is healthy afterwards.
