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
│  Relay Proxy     │
│  (agent owner)   │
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

- **Privilege separation** — run as the agent owner with a group-shared socket, or use a root bootstrap for a client-owned socket
- **Key filtering** — restrict which keys are exposed via pubkey files or SHA256 fingerprints
- **Byte relay mode** — transparent bidirectional relay when no filter is configured
- **Socket access** — use a group-shared `0660` socket or a client-owned `0600` socket
- **Agent probing** — checks for an SSH agent response before relaying
- **launchd integration** — install as a persistent daemon with `--install` / `--uninstall` / `--status`
- **Auto-detection** — automatically finds upstream sockets (1Password, system `ssh-agent`, `$SSH_AUTH_SOCK`)
- **Debug logging** — set `DEBUG_RELAY=1` to log protocol messages

## Installation

```bash
git clone https://github.com/hasegaw/ssh-agent-relay.git
cd ssh-agent-relay
make build
```

Requires Go 1.26.3 or later.

## Usage

| Parameter | Description |
|-----------|-------------|
| `<client_user>` | The user who will connect to the relay (positional arg or `SSH_PROXY_CLIENT`) |
| `-o <owner>` | The user who owns the SSH agent (or `SSH_PROXY_OWNER`) |
| `-s <socket>` | Upstream agent socket path (auto-detected if omitted; or `SSH_PROXY_SOCKET`) |
| `-l <socket>` | Absolute path to the real listen socket (required, or `SSH_PROXY_LISTEN`) |
| `--socket-group <group>` | Run as the non-root agent owner and share the socket with this group |
| `--log-file <path>` | Append logs to a private file opened by the agent owner |
| `--sign-hook <path>` | Run an absolute shell script path for pending and completed signing events |
| `--sign-hook-timeout <duration>` | Limit each script invocation (default: `5s`). Requires `--sign-hook`. |
| `-a <files>` | Space-separated paths to `.pub` files for key filtering (`SSH_PROXY_ALLOW_KEYS`) |
| `-f <fps>` | Space-separated SHA256 fingerprints for key filtering (`SSH_PROXY_ALLOW_FINGERPRINTS`) |
| `-h, --help` | Show usage help |

### Run as the agent owner

Use a dedicated group for the users allowed to connect. Create a listen directory owned by the agent owner, with the dedicated group and mode `0710`. Give that group permission to traverse the directories above it. Keep the upstream socket and private keys in a separate directory accessible only to the agent owner.

For example, run the following as `ssh-agent-hasegaw` after starting its upstream agent. In this example `/Library/SSHAgentRelay/hasegaw` is the dedicated listen directory and `ssh-agent-clients` includes `hasegaw`.

```bash
./ssh-agent-relay hasegaw -o ssh-agent-hasegaw \
  -s /Users/ssh-agent-hasegaw/.ssh/agent.sock \
  -l /Library/SSHAgentRelay/hasegaw/relay.sock \
  --socket-group ssh-agent-clients
```

Users with access to the relay socket can request signatures. Use `-a` or `-f` to limit which keys they can use. To use the SSH configuration examples below, run this as the client user:

```bash
ln -s /Library/SSHAgentRelay/hasegaw/relay.sock ~/.ssh/ssh-agent-relay.sock
```

### Run with a client-owned socket

Start the relay with root privileges and omit `--socket-group`. Set `-l` to a real socket path under an existing directory hierarchy controlled by root, such as `/Library/SSHAgentRelay/lapis.sock`. The directory hierarchy must contain no symlinks and must be writable only by root. The relay creates the socket for the client with mode `0600`, then drops to the agent owner's UID. The client can create a symlink in their home directory.

```bash
sudo ./ssh-agent-relay lapis -o hasegaw -l /Library/SSHAgentRelay/lapis.sock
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

Register the relay as a macOS system LaunchDaemon. With `--socket-group`, the job starts as the agent owner and runs without a user login. Register and initialize the upstream agent separately.

```bash
sudo /path/to/ssh-agent-relay hasegaw -o ssh-agent-hasegaw \
  -s /Users/ssh-agent-hasegaw/.ssh/agent.sock \
  -l /Library/SSHAgentRelay/hasegaw/relay.sock \
  --socket-group ssh-agent-clients --install
/path/to/ssh-agent-relay hasegaw -o ssh-agent-hasegaw --status
sudo /path/to/ssh-agent-relay hasegaw -o ssh-agent-hasegaw --uninstall
```

The plist is written to `/Library/LaunchDaemons/jp.wyrm.hasegaw.ssh-agent-relay.<client>-<owner>.plist`. When using a client-owned socket, install the binary at a root-controlled path before registering the job.

The relay opens its log as the agent owner. The default for a LaunchDaemon is `~/Library/Logs/ssh-agent-relay/<job-label>.log` under the agent owner's home. Use `--log-file` to choose another absolute path.

## Environment Variables

| Variable | Description |
|----------|-------------|
| `SSH_PROXY_CLIENT` | Client user name or UID (fallback for positional arg) |
| `SSH_PROXY_OWNER` | Owner user name or UID (fallback for `-o`) |
| `SSH_PROXY_SOCKET` | Upstream agent socket path |
| `SSH_PROXY_LISTEN` | Absolute path to the real listen socket |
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

## Signing request logs

In both relay modes, each signing request records the socket peer and its ancestor chain as captured at connection time. On macOS, the relay logs the peer's PID, effective UID, and account name when available. Each process entry includes the PID, parent PID, effective UID, and short process name. These entries omit command arguments, environment variables, and signing payloads. A failed lookup leaves any available process information in the log and does not affect relay behavior.

The ancestry describes the process that connected to the socket. It is diagnostic information because a process can pass a connected descriptor to another process or change its name. Platforms without an inspection adapter report that the process information is unavailable.

### Signing notification hook

Use `--sign-hook /absolute/path/to/notify.sh` in either relay mode, including with `--install`. The relay runs the script with `/bin/sh` as the non-root agent owner, from that owner's home directory. The script gets `HOME`, a system `PATH`, and the event variables below.

The same script receives two event types when configured:

- `pending` is a notification for one signing request that is still awaiting an agent reply one second after it was forwarded. The relay skips a queued notification if the request finishes before the script starts.
- `completed` includes attempts grouped by socket peer process and UID. The batch becomes eligible two seconds after the relay's last upstream connection for that process closes. An open connection holds the batch. If the relay cannot identify the peer process, it groups attempts by socket connection.

Notifications run independently of signing. Pending and completed invocations can overlap. A script has five seconds to finish by default. Use `--sign-hook-timeout 15s` to allow longer invocations. A full notification queue drops notifications rather than blocking the relay.

| Variable | Value |
|----------|-------|
| `SSH_AGENT_RELAY_SIGN_EVENT` | `pending` for an outstanding signature or `completed` for a batch of results |
| `SSH_AGENT_RELAY_SIGN_EVENTS` | JSON array of attempts with UTC `requested_at`, optional UTC `completed_at`, SHA-256 `fingerprint`, `key_type`, `result`, and `reason`. Pending attempts omit `completed_at`. |
| `SSH_AGENT_RELAY_SIGN_PEER_USER`, `SSH_AGENT_RELAY_SIGN_PEER_UID`, `SSH_AGENT_RELAY_SIGN_PEER_PID` | Socket peer's account name, effective UID, and PID where available |
| `SSH_AGENT_RELAY_SIGN_ANCESTRY`, `SSH_AGENT_RELAY_SIGN_PEER_ERROR` | Initial peer ancestry as JSON and any lookup error |
| `SSH_AGENT_RELAY_SIGN_REQUESTED_AT`, `SSH_AGENT_RELAY_SIGN_COMPLETED_AT` | Earliest request and latest outcome among the recorded attempts. Completion time is empty for `pending`. |
| `SSH_AGENT_RELAY_SIGN_FINGERPRINT`, `SSH_AGENT_RELAY_SIGN_KEY_TYPE` | Values common to all recorded attempts, empty when they differ or the batch is incomplete |
| `SSH_AGENT_RELAY_SIGN_RESULT`, `SSH_AGENT_RELAY_SIGN_REASON` | Shared result and reason. A pending request has result `pending` and reason `awaiting_agent_response`. A completed batch with different outcomes has result `mixed`. An empty reason is normal for success. |
| `SSH_AGENT_RELAY_SIGN_OMITTED` | Attempts beyond the 32-event batch limit. If nonzero, the batch result is `incomplete`. |

An individual result of `success` means the agent returned a signature. `denied` means the relay's key filter blocked it. `failure` covers an agent rejection or invalid request, and `unknown` means the relay could not observe the result. A signing result does not indicate whether a remote SSH server accepted the key, and the hook receives no destination hostname, IP address, or signing payload.

## Security

- The real listen socket lives in an owner-controlled directory. Client home directories can contain a symlink to it.
- Startup refuses to replace a regular file, symlink, or live socket. A stale socket owned by the relay or client can be removed.
- The upstream directory should be controlled by the agent owner. The relay checks the upstream socket type and probes the agent protocol.

## Project Structure

```
main.go              # Entry point, CLI parsing, subcommands
config/
  loader.go          # Configuration loading (env, user resolution, socket auto-detect)
  loader_test.go     # Tests for VerifySocketPath
internal/peerprocess/  # Socket peer credentials and process ancestry
relay/
  relay.go           # Bidirectional byte relay
  protocol.go        # SSH agent protocol parsing, identity filtering, sign request filtering
  filter.go          # AllowedKeys management (pubkeys, fingerprints)
  socket.go          # Socket creation, validation, security checks
  sign_audit.go      # Signing request logs and request/response tracking
  sign_hook.go       # Pending and completed signing event delivery to scripts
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
| `make run` | Build and run without command-line flags. Set `SSH_PROXY_CLIENT` and `SSH_PROXY_LISTEN` beforehand. |

Run the binary directly to pass flags such as `--socket-group` or `--sign-hook`.

## License

MIT
