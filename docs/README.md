# Abox Documentation

## Getting Started

| Goal | Document |
|------|----------|
| Quick start | [Quickstart Guide](quickstart.md) |
| System requirements | [Requirements](requirements.md) |
| macOS support | [macOS Support](macos.md) |
| Backend support matrix | [Support Matrix](support-matrix.md) |
| Shell completion | [Shell Completion](shell-completion.md) |

## Configuration

| Topic | Document |
|-------|----------|
| abox.yaml reference | [Configuration](abox-yaml.md) |
| Base images | [Base Images](base-images.md) |
| Provision scripts | [Provisioning](provisioning.md) |

## Security & Networking

| Topic | Document |
|-------|----------|
| Security model | [Security Design](security.md) |
| Hardening | [Hardening](hardening.md) |
| DNS/HTTP filtering | [Filtering](filtering.md) |
| Secret injection | [Secrets](secrets.md) |
| Privilege helper | [Privilege Helper](privilege-helper.md) |
| VMware backend (experimental) | [VMware Backend](vmware.md) |

## Operations

| Topic | Document |
|-------|----------|
| SSH, SCP, mounts | [VM Access](vm-access.md) |
| Export/import | [Export & Import](export-import.md) |
| Problem solving | [Troubleshooting](troubleshooting.md) |

## Examples

| Example | Description |
|---------|-------------|
| [Claude Code](../examples/claude/) | Claude Code agent setup |
| [Claude Code (AlmaLinux)](../examples/claude-almalinux/) | Same on RHEL-based AlmaLinux |
| [GNOME Desktop](../examples/gnome-desktop/) | Desktop VM with XRDP remote access |
| [Claude Desktop](../examples/claude-desktop/) | Claude Desktop in a GNOME desktop VM over XRDP |
| [OpenCode](../examples/opencode/) | OpenCode agent setup |

## Developer Reference

See [CLAUDE.md](../CLAUDE.md) for architecture, codebase navigation, and internal details.
