# Claude Desktop Example

An abox instance running [Claude Desktop for Linux](https://code.claude.com/docs/en/desktop-linux) in a GNOME desktop session, accessible over RDP. Builds on the [GNOME Desktop example](../gnome-desktop/).

## How Claude Desktop is installed

Rather than downloading the signing key during provisioning (or piping a script into a shell), the apt signing key and repository source are checked in under [`overlay/`](overlay/) and copied into the VM:

| File | Purpose |
|------|---------|
| `overlay/usr/share/keyrings/claude-desktop-archive-keyring.asc` | Anthropic's apt signing key |
| `overlay/etc/apt/sources.list.d/claude-desktop.list` | `https://downloads.claude.ai/claude-desktop/apt/stable stable main` |

The key was checked against the fingerprint published in the docs (`31DDDE24DDFAB679F42D7BD2BAA929FF1A7ECACE`) when it was added; any later change to it shows up in git history. `scripts/05-claude-desktop.sh` runs `apt-get install claude-desktop`, so apt verifies the package against that key.

The package's install script leaves a sources file it did not write alone, so the overlay's entry stays in place and `sudo apt update && sudo apt upgrade` picks up new releases (the app does not update itself on Linux).

To check the key yourself:

```bash
gpg --show-keys overlay/usr/share/keyrings/claude-desktop-archive-keyring.asc
```

## Prerequisites

An RDP client on the host. See the [GNOME Desktop example](../gnome-desktop/README.md#prerequisites).

## Setup

```bash
cd examples/claude-desktop
abox up
abox forward add claude-desktop 3389:3389
```

Provisioning takes several minutes: it installs the GNOME desktop and Claude Desktop.

## Connect

Connect your RDP client to `localhost:3389` and log in as `ubuntu` / `ubuntu` (change it with `passwd` afterwards). Launch **Claude** from the app grid, or run `claude-desktop` in a terminal, and sign in. Sign-in is stored in GNOME Keyring.

## Network Access

Provisioning runs with filtering in passive mode, so the allowlist only covers what the VM needs afterwards: the Ubuntu archive (`ubuntu.com`) for updates, and Claude (`claude.ai`, `claudeusercontent.com`, `anthropic.com`); each entry also matches its subdomains, so `claude.ai` covers the apt repository at `downloads.claude.ai`. Signing in with Google, or using connectors and MCP servers, needs more domains. Look for what was blocked and add it:

```bash
abox dns logs claude-desktop --jq 'select(.action == "block") | .domain'
abox allowlist add claude-desktop accounts.google.com
```

### Proxy and CA in the desktop session

The VM reaches the network only through the abox HTTP proxy, which inspects TLS with its own CA. Shells get both from `/etc/environment` and `/etc/profile.d`, but Electron apps in a GNOME session read their proxy from GNOME settings and trust CAs from NSS, which does not read `/etc/ssl/certs`. `scripts/06-desktop-proxy.sh` therefore:

- sets GNOME's system proxy as a dconf default (`/etc/dconf/db/local.d/00-abox-proxy`)
- points NSS's built-in root module (`libnssckbi.so`) at p11-kit's trust module, so Chromium-based apps trust the system CA store, abox CA included, for every user (the approach Fedora uses)
- adds `NODE_EXTRA_CA_CERTS` to `/etc/environment` for Node.js inside the app

This also covers other Chromium-based apps you install in the VM.

## Limitations

- **Cowork** is not set up. It runs a VM of its own and needs `/dev/kvm`, which this VM does not have without nested virtualization, so QEMU and OVMF (recommended by the package) are not installed.
- **Quick Entry** hotkeys work under X11, which is what the xrdp session uses.

## Troubleshooting

See the [GNOME Desktop example](../gnome-desktop/README.md#troubleshooting) for RDP issues. If the app cannot connect:

```bash
# Proxy GNOME hands to apps (expect 'manual')
abox ssh claude-desktop -- gsettings get org.gnome.system.proxy mode
# Requests the proxy refused
abox http logs claude-desktop --jq 'select(.action == "block") | .domain'
```

## Cleanup

```bash
abox down --remove
```
