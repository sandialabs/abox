# Security Design

This document describes abox's security design goals and the defense-in-depth approach used to isolate AI coding agents.

## Overview

Abox is designed to sandbox autonomous AI coding agents that have shell access. These agents can execute arbitrary commands, making them a potential vector for:

- **Data exfiltration** - Sending sensitive data to external servers
- **Lateral movement** - Accessing other systems on the local network
- **Command and control** - Receiving instructions from remote servers
- **Resource abuse** - Using compute for unauthorized purposes

Abox addresses these threats through multiple security layers that work together.

## Threat Model

**Assumed Attacker Capabilities:**
- Full shell access within the VM
- Ability to install packages and run arbitrary code
- Knowledge of common bypass techniques

**Trust Boundaries:**
- The VM is untrusted
- The host system and local network must be protected
- Only explicitly allowlisted external services should be reachable

## Defense in Depth

Abox implements multiple independent security layers. Each layer provides protection even if other layers are bypassed.

```mermaid
flowchart TB
    subgraph VM["VM (Untrusted)"]
        app[Application]
    end

    subgraph Layers["Security Layers"]
        direction TB
        subgraph L1["Layer 1: Application Filtering"]
            L1a["DNS Allowlist<br/>Unknown domains return NXDOMAIN"]
            L1b["HTTP/HTTPS Proxy Filter<br/>Domain filtering + SSRF protection"]
        end
        L2["Layer 2: Network Filter (nwfilter)<br/>Only HTTP proxy traffic outbound<br/>All other protocols blocked"]
        L3["Layer 3: Host-Only Network Isolation<br/>Per-instance /24 subnet, no uplink/NAT<br/>Host FORWARD default-deny"]
    end

    subgraph External["External Network"]
        internet[Internet]
    end

    app --> L1
    L1 --> L2
    L2 --> L3
    L3 --> internet
```

### How Attacks Are Blocked

```mermaid
flowchart TB
    subgraph Attacks["Attack Vectors"]
        A1["Resolve malicious domain"]
        A2["Connect to IP directly"]
        A3["Use non-HTTP protocol"]
        A4["Access host/LAN services"]
        A5["Receive inbound C2 connection"]
    end

    subgraph Blocked["Blocked By"]
        subgraph L1["Layer 1: Application Filtering"]
            L1a["DNS Allowlist"]
            L1b["HTTP/HTTPS Proxy (SSRF)"]
        end
        L2["Layer 2: nwfilter"]
        L3["Layer 3: Host-Only Isolation"]
    end

    A1 -.->|"NXDOMAIN"| L1a
    A2 -.->|"Proxy only"| L2
    A3 -.->|"Dropped"| L2
    A4 -.->|"403 Forbidden"| L1b
    A5 -.->|"No route"| L3
```

### Layer 1: Application Filtering

Layer 1 consists of two peer filters that share a unified allowlist. The **DNS filter** intercepts all DNS queries and returns NXDOMAIN for non-allowlisted domains. The **HTTP/HTTPS proxy filter** validates Host headers against the allowlist and blocks requests to private IPs (SSRF protection). Both support hot-reload and per-instance configuration.

For detailed architecture, request flows, and management commands, see [Filtering](filtering.md).

### Layer 2: Network Filter (nwfilter)

A single libvirt nwfilter is always applied to a started instance, imposing
packet-level restrictions. Whether non-allowlisted domains are reachable is
controlled by the active/passive allowlist mode at Layer 1, not by this filter.

The filter is **stateful and default-deny in both directions**. Outbound, only
specific services on the gateway are allowed; inbound, the only *new* connection
permitted is host→guest SSH. libvirt tracks connection state per rule (`statematch`
defaults to true); rather than depend on the exact reverse-direction rule libvirt
derives per allow, we make the policy explicit — each initiator sets `state='NEW'`
and the return path is admitted by dedicated `ESTABLISHED,RELATED` accepts in both
directions:

```xml
<!-- Return traffic for established connections, both directions -->
<rule action='accept' direction='in'><all state='ESTABLISHED,RELATED'/></rule>
<rule action='accept' direction='out'><all state='ESTABLISHED,RELATED'/></rule>

<!-- Host->guest SSH (the only new inbound connection) -->
<rule action='accept' direction='in'><tcp dstportstart='22' state='NEW'/></rule>

<!-- Guest-initiated allowlist (new): DNS, HTTP proxy, ICMP to gateway.
     No DHCP rule: the guest is statically addressed via cloud-init. -->
<rule action='accept' direction='out'><udp dstipaddr='GATEWAY' dstportstart='53' state='NEW'/></rule>
<rule action='accept' direction='out'><tcp dstipaddr='GATEWAY' dstportstart='PROXY_PORT' state='NEW'/></rule>
<rule action='accept' direction='out'><icmp dstipaddr='GATEWAY' state='NEW'/></rule>

<!-- Default deny, both directions -->
<rule action='drop' direction='in'><all/></rule>
<rule action='drop' direction='out'><all/></rule>
```

Host→guest SSH is scoped to port 22 only; the bridge is host-only, so the host is
the sole possible initiator of inbound traffic. The HTTP proxy accept is always
emitted; the filter permits DNS, the HTTP proxy, and gateway ICMP and denies
everything else. Private IP protection is handled by the HTTP proxy's SSRF
protection.

The macOS backend enforces the equivalent policy with pf: a per-instance anchor
whose outbound default-deny mirrors the rules above, plus a single
`pass ... from <gateway> to <subnet> port 22` that admits host→guest SSH (the
reply rides pf's connection state).

### Layer 3: Host-Only Network Isolation

Each instance gets its own **host-only** (isolated) network — there is no NAT and
no uplink, so the guest has no direct route to the internet. All external
connections are made *by the host* on the guest's behalf, through the DNS filter
and HTTP proxy:

- **Unique /24 subnet** - e.g., 10.10.10.0/24, 10.10.11.0/24
- **No uplink / no NAT** - the guest cannot route to the internet directly; the
  host originates all egress via the filtering proxies
- **Host FORWARD default-deny** - a per-bridge iptables FORWARD chain drops
  forwarded guest traffic as defense-in-depth, independent of the topology
- **No inbound** - External systems cannot initiate connections to the VM
- **Separate bridge** - Each instance has its own bridge interface, which also
  isolates instances from one another

This uniform host-only model applies across all backends (libvirt, vfkit, and
VMware). Earlier abox releases gave libvirt instances a NAT network; instances
created before this change keep their NAT topology until recreated. To migrate a
legacy instance to host-only, run `abox remove` followed by `abox create` —
this redefines the network. (`abox restart` is stop+start and does *not* redefine
an existing network, so it leaves a legacy NAT instance on its NAT uplink.)

## Filtering Approaches

Abox provides two complementary filtering mechanisms (DNS and HTTP proxy), both sharing the same allowlist. Use both for defense in depth — the HTTP proxy catches requests that bypass DNS filtering (e.g., DoH). For detailed architecture and operating modes, see [Filtering](filtering.md).

## Multi-User Hosts

Several resources abox manages are host-global and shared by every user of the
machine: the libvirt object namespaces (qemu:///system), the bridge interface
namespace, host iptables, and the /24 subnet space. abox keeps users from
colliding — and from reaching each other's host state through abox's own
privileged path — with three mechanisms:

- **Per-user resource names.** The libvirt domain (`abox-<uid>-<name>`),
  nwfilter (`abox-<uid>-<name>-traffic`), and bridge (`abx-<hash(uid/name)>`)
  are derived from the owning uid, so two users' same-named instances never
  share an object. libvirt instances created by abox v0.10 or earlier used
  name-only names; v0.11 refuses them rather than renaming them in place, and
  they are salvaged with export/remove/import — see
  [Troubleshooting](troubleshooting.md#pre-v011-instances-libvirt).
- **Helper-side ownership checks.** The privilege helper authorizes every
  egress request by recomputing the caller's bridge from the socket peer uid
  (see [Privilege Helper](privilege-helper.md)); one user's helper cannot
  rewrite another user's iptables chains. Storage requests were already scoped
  to the caller's own per-uid tree.
- **Cross-user subnet checks.** Subnet allocation skips ranges claimed by any
  network defined on the shared libvirtd (including stopped ones), and network
  creation re-verifies after defining, backing out and re-allocating if two
  users raced onto the same /24.

**Residual risk — libvirt group:** libvirt itself has no per-user access
control on qemu:///system without polkit ACLs. Any member of the `libvirt`
group can `virsh destroy`/`undefine` any domain on the host, abox-created or
not. The guarantees above close *accidental* collisions and abox's *privileged*
paths; they cannot stop a hostile libvirt-group member. Deployments that need
that separation must add polkit ACL rules. All users on a shared host should
run the same abox version — a user on an older abox still creates shared-named
objects until they upgrade.

**Pre-v0.11 instances:** the name-only objects of a libvirt instance created by
abox v0.10 or earlier (`abox-<name>`, bridge `abox-<name>`/`ab-<hash>`, nwfilter
`abox-<name>-traffic`) cannot be ownership-verified — any user can derive the
names. The v0.11 privilege helper therefore refuses every egress request for
such a bridge, and `abox remove` never deletes their network, nwfilter, or
firewall rules; it prints the commands instead. It undefines the old domain,
and `abox export` reads its disk, only after verifying the domain uses the
instance's own disk. The per-user namespace is prefix-disjoint (`abx-` vs
`abox-`/`ab-`), so no name-only bridge can target a current instance's bridge.

**Residual risk — VMware vmnet interfaces (experimental backend):** `vmnetN`
interfaces are shared VMware infrastructure, not derivable from (uid,
instance), and no root-trustable ownership registry exists (abox's vmnet
registry is a user-writable file). The helper therefore allows egress
operations on `vmnetN` names for any caller, with an audit record. On a shared
multi-user host, one user can rewrite or flush another user's VMware-instance
egress rules (including its DNS REDIRECT). The VMware backend is an explicit
experimental opt-in (`ABOX_BACKEND=vmware`); do not use it on hosts with
untrusted local users.

**macOS pf anchors.** On macOS, egress is enforced by a pf anchor for each
instance. The helper names the anchor `abox/u<uid>_<instance>`, taking the uid
from the socket peer credentials (`LOCAL_PEERCRED`), never from the request.
That has three consequences:

- **No cross-user loads or flushes.** One user's helper cannot load into or
  flush another user's anchor.
- **No subnet hijacking.** Before loading, the helper queries the live
  `abox/*` anchors. It refuses if any other anchor already has rules keyed on
  the requested subnet. pf evaluates the `abox/*` children with `quick`
  first-match, so a second anchor on the same subnet could otherwise pass that
  guest's traffic to a proxy or DNS port the caller controls. The check fails
  closed: if the anchors cannot be listed, the load is refused.
- **Pre-v0.11 anchors are a residual risk.** Anchors from abox v0.10.x are named
  `abox/<instance>` and carry no owner. The helper never loads into them. It
  flushes them on any caller's `FlushAnchor` for that instance name, and logs
  each flush to the audit log.

  Until such an anchor is gone, another local user who can run the helper can
  flush it. That removes enforcement for that instance until its next start.
  Once the anchor is flushed, the subnet-claim check no longer sees it, so that
  user could also load their own anchor for the instance's subnet. The rules in
  that anchor would redirect the guest's DNS and proxy traffic to filter ports
  the other user controls, so the risk is interception, not just lost
  enforcement. The helper does not tie a subnet to the caller's own allocation;
  it only refuses a subnet that another loaded anchor already claims. A
  per-user anchor that is already loaded is therefore protected, and a stopped
  instance's subnet that someone else claims makes its next start fail closed.

  Stop running instances with abox v0.10.x before upgrading (or restart them
  after) so their rules move to the per-user anchor. On macOS the helper runs via sudo, so this only matters on
  hosts that grant non-admin users passwordless sudo for `abox
  privilege-helper`.

## Input Validation

Abox validates all user-controlled inputs to prevent injection attacks:

### Instance Name Validation

```
Pattern: ^[a-zA-Z][a-zA-Z0-9_-]{0,62}$
```

- Must start with a letter
- May contain letters, numbers, underscores, hyphens
- Maximum 63 characters
- Used safely in libvirt names, paths, and iptables rules

### MAC Address Validation

```
Pattern: ^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$
```

- Standard colon-separated format
- Validates before use in XML

### XML Escaping

All user-controlled values are HTML-escaped before inclusion in libvirt XML templates, preventing XML injection attacks.

**Note:** Custom domain templates (via `overrides.libvirt.template`) bypass the default hardened template. XML escaping of template variables is still applied, but the template itself controls VM configuration. See [Hardening](hardening.md) for what the defaults provide.

## Known Limitations

### DNS-over-HTTPS (DoH) Bypass

Applications that use DNS-over-HTTPS can bypass DNS filtering:
- DoH queries go to HTTPS endpoints (port 443)
- These are allowed by the nwfilter
- The DNS allowlist cannot intercept encrypted DNS

**Mitigation:** The HTTP proxy filter validates the destination domain at
connection time, providing a second layer of protection. Requests to
non-allowlisted domains are blocked even if DNS was bypassed.

### Direct IP Connections

If an attacker knows the IP address of a service:
- They can attempt direct connections without DNS
- The nwfilter blocks all direct connections (only proxy traffic to gateway allowed)
- The HTTP proxy blocks requests to private IPs (SSRF protection)

**Mitigation:** Direct IP connections are blocked at the network layer. Even via the proxy, private IPs are blocked.

### Passive Mode

Passive mode allows all traffic for discovery/debugging — never use it with untrusted workloads. See [Filtering: Operating Modes](filtering.md#operating-modes) for details.

### Healthcheck Domain

The domain `healthcheck.abox.local` receives special handling in both filters:
- DNS filter returns `127.0.0.1` for this domain regardless of mode or allowlist
- HTTP filter returns `200 OK` for requests to this domain regardless of mode or allowlist

This exists to support diagnostic tooling and health checks. No external connection is made - both filters return static responses directly. This domain cannot be used for data exfiltration.

## Security Monitoring (Tetragon)

Abox optionally integrates [Tetragon](https://tetragon.io/) for runtime security monitoring inside the VM. Enable it with `monitor.enabled: true` in `abox.yaml` or `--monitor` on `abox create`.

When enabled, the monitor daemon streams security events from the VM via virtio-serial:

- **exec** — Process execution (binary path, arguments, UID)
- **file** — File access events (path, operation)
- **net** — Network connection events (destination, port, protocol)

The monitor daemon runs independently — if it fails, the instance continues operating normally. View events with:

```bash
abox monitor status dev    # Check if monitor is running
abox monitor logs dev      # View event stream
```

## Traffic Capture (tap)

Abox can capture raw network traffic from an instance's bridge interface for offline analysis or IDS monitoring:

```bash
abox tap dev                   # Live decoded output
abox tap dev -o capture.pcap   # Save to file
```

Because the HTTP proxy performs TLS interception, `abox tap` also exports the TLS session keys so tools like Wireshark and Suricata can decrypt HTTPS traffic in the capture. The key file is written to `logs/keys.log` in the instance directory.

```bash
# Decrypt a saved capture
tshark -o tls.keylog_file:~/.local/share/abox/instances/dev/logs/keys.log \
  -r capture.pcap -Y http
```

DNS traffic is unencrypted on the bridge and requires no key file. HTTPS decryption requires MITM to be enabled (the default).

Requires `tcpdump` to be installed on the host.

## Best Practices

For operational best practices (allowlist management, mode selection, profiling workflow), see [Filtering: Best Practices](filtering.md#best-practices).

## See Also

- [Hardening](hardening.md) - Host-side VM hardening and guest hardening guidance
- [Filtering](filtering.md) - DNS and HTTP filter implementation details
- [Configuration Reference](abox-yaml.md) - Security-related configuration options
