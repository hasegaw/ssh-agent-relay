# SSH Agent Relay

A lightweight Unix domain socket proxy for securely sharing an SSH agent between different Unix users on macOS.

## Overview

SSH Agent Relay lets you expose an SSH agent (e.g. 1Password SSH Agent, `ssh-agent`, or any agent on a Unix socket) to a different Unix user. It handles privilege separation, key filtering, and optional `launchd` integration.

```
┌──────────────────┐
│  SSH Client      │
│  (real_user)     │
└───────┬──────────┘
        │  ~/.ssh/ssh-agent-relay.sock
┌───────▼──────────┐
│  Relay Proxy     │  ← root bootstrap, then drops privileges
│  (root → owner)  │
└───────┬──────────┘
        │  upstream agent socket
┌───────▼──────────┐
│  SSH Agent       │
│  (1Password etc) │
└──────────────────┘
```

## Disclaimer

**This is a security-critical tool that is still under active development and has not undergone independent security audit.**

- **Linux is not tested**: The relay has been developed and tested primarily on macOS. Linux compatibility is expected but not guaranteed. Contributions and bug reports for Linux are welcome.
- **Use at your own risk**: As with any tool that handles SSH credentials, you should carefully review the source code before deploying it in production.
- **Report issues**: If you find a vulnerability or unexpected behavior, please open an issue.

## Features

- **Privilege separation** — root only creates the listen socket; the relay worker runs as the agent owner
- **Key filtering** — restrict which keys are exposed via pubkey files or SHA256 fingerprints
- **Byte relay mode** — transparent bidirectional relay when no filter is configured
- **Socket security** — validates socket paths, checks for symlinks, verifies ownership and permissions (`0600`)
- **Agent probing** — confirms the upstream socket is a real SSH agent before relaying
- **launchd integration** — install as a persistent daemon with `--install` / `--uninstall` / `--status`
- **Auto-detection** — automatically finds upstream sockets (1Password, system `ssh-agent`, `$SSH_AUTH_SOCK`)
- **Debug logging** — set `DEBUG_RELAY=1` to log protocol messages

## Installation

```bash
git clone https://github.com/hasegaw/ssh-agent-relay.git
cd ssh-agent-relay
make build
```

Requires Go 1.26+.

## Usage

### Basic run

```bash
sudo ./ssh-agent-relay <client_user> -o <owner_user>
```

| Parameter | Description |
|-----------|-------------|
| `<client_user>` | The user who will connect to the relay (positional arg or `SSH_PROXY_CLIENT`) |
| `-o <owner>` | The user who owns the SSH agent (or `SSH_PROXY_OWNER`) |
| `-s <socket>` | Upstream agent socket path (auto-detected if omitted; or `SSH_PROXY_SOCKET`) |
| `-l <socket>` | Listen socket path (default: `~<client>/.ssh/ssh-agent-relay.sock`; or `SSH_PROXY_LISTEN`) |
| `-a <files>` | Space-separated paths to `.pub` files for key filtering (`SSH_PROXY_ALLOW_KEYS`) |
| `-f <fps>` | Space-separated SHA256 fingerprints for key filtering (`SSH_PROXY_ALLOW_FINGERPRINTS`) |
| `-h, --help` | Show usage help |

After starting, set `SSH_AUTH_SOCK` on the client side:

```bash
export SSH_AUTH_SOCK=~/.ssh/ssh-agent-relay.sock
```

The default listen socket path is `~<client>/.ssh/ssh-agent-relay.sock`.

### Examples

**Expose 1Password SSH agent to user `lapis`:**

```bash
sudo ./ssh-agent-relay lapis
```

**Restrict to specific keys:**

```bash
sudo ./ssh-agent-relay devuser -o admin -a ~/.ssh/id_ed25519.pub -f SHA256:abc123...
```

**Custom upstream socket:**

```bash
sudo ./ssh-agent-relay bob -s /run/agent.sock
```

### SSH Config Examples

After the relay is running, add entries to `~/.ssh/config` to route SSH connections through the relay socket.

**Global default (all hosts):**

```ssh-config
# Use the relay socket for all SSH connections
Host *
    IdentityAgent ~/.ssh/ssh-agent-relay.sock
```

**GitHub only:**

```ssh-config
Host github.com
    HostName github.com
    User git
    IdentityAgent ~/.ssh/ssh-agent-relay.sock
```

### launchd Integration

Register the relay as a macOS LaunchDaemon:

```bash
sudo ./ssh-agent-relay <client_user> --install -o <owner_user>
./ssh-agent-relay <client_user> --status -o <owner_user>
sudo ./ssh-agent-relay <client_user> --uninstall -o <owner_user>
```

The plist is written to `/Library/LaunchDaemons/jp.wyrm.hasegaw.ssh-agent-relay.<client>-<owner>.plist`.

Logs are written to `~/Library/Logs/ssh-agent-relay/` under the owner's home directory.

## Environment Variables

| Variable | Description |
|----------|-------------|
| `SSH_PROXY_CLIENT` | Client user name or UID (fallback for positional arg) |
| `SSH_PROXY_OWNER` | Owner user name or UID (fallback for `-o`) |
| `SSH_PROXY_SOCKET` | Upstream agent socket path |
| `SSH_PROXY_LISTEN` | Listen socket path (default: `~<client>/.ssh/ssh-agent-relay.sock`) |
| `SSH_PROXY_ALLOW_KEYS` | Space-separated pubkey file paths |
| `SSH_PROXY_ALLOW_FINGERPRINTS` | Space-separated SHA256 fingerprints |
| `DEBUG_RELAY` | Set to `1` to log raw byte-relay messages |
| `DEBUG_FILTER` | Set to `1` to log filter-level protocol messages |

## Key Filtering

When `-a` or `-f` flags are provided, the relay inspects SSH agent protocol messages and:

1. **Filters `SSH_AGENTC_REQUEST_IDENTITIES` responses** — only allowed keys are returned to the client
2. **Blocks `SSH_AGENTC_SIGN_REQUEST` for denied keys** — returns `SSH_AGENT_FAILURE`
3. **Rejects agent management requests** — adding, removing, locking, unlocking, and unknown requests are blocked. The OpenSSH `session-bind@openssh.com` extension is passed through for destination-constrained keys.

Without any filter, the relay operates in transparent byte-relay mode.

## Security

- **Socket permissions**: listen socket is `0600` owned by the client user
- **Privilege drop**: relay worker runs as the agent owner, not root
- **Symlink protection**: socket paths are verified before and after connection to prevent TOCTOU attacks
- **Directory validation**: parent directory must not be world-writable or a symlink
- **Agent probing**: upstream socket is verified to be a real SSH agent before relaying

## Project Structure

```
main.go              # Entry point, CLI parsing, subcommands
config/
  loader.go          # Configuration loading (env, user resolution, socket auto-detect)
  loader_test.go     # Tests for VerifySocketPath
relay/
  relay.go           # Bidirectional byte relay
  protocol.go        # SSH agent protocol parsing, identity filtering, sign request filtering
  filter.go          # AllowedKeys management (pubkeys, fingerprints)
  socket.go          # Socket creation, validation, security checks
  testdata/          # Test key files (ed25519, RSA, ECDSA)
launchd/
  launchd.go         # launchd plist generation and management
```

## Makefile Targets

| Target | Description |
|--------|-------------|
| `make build` | Build the binary (runs tests first) |
| `make test` | Run tests |
| `make lint` | Run linter |
| `make clean` | Remove build artifacts |
| `make run` | Build and run |

## License

MIT
