package main

import (
	"fmt"
	"log"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"syscall"

	"github.com/hasegaw/ssh-agent-relay/config"
	"github.com/hasegaw/ssh-agent-relay/launchd"
	"github.com/hasegaw/ssh-agent-relay/relay"
)

// cliArgs holds the parsed command-line arguments.
type cliArgs struct {
	client            string // positional arg or SSH_PROXY_CLIENT env
	owner             string // -o flag or SSH_PROXY_OWNER env
	upstreamSocket    string // -s flag or SSH_PROXY_SOCKET env
	listenSocket      string // -l flag or SSH_PROXY_LISTEN env
	allowPubkeys      string // -a flag or SSH_PROXY_ALLOW_KEYS env
	allowFingerprints string // -f flag or SSH_PROXY_ALLOW_FINGERPRINTS env
	mode              string // "install", "uninstall", "status", or "" (run)
}

// parseArgs extracts mode from --install/--uninstall/--status,
// -o/--owner, -s/--socket, -l/--listen, and the positional CLIENT arg.
// All can appear in any order.
func parseArgs(args []string) (cliArgs, error) {
	var result cliArgs
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--install":
			if result.mode != "" {
				return result, fmt.Errorf("multiple mode flags specified")
			}
			result.mode = "install"
		case "--uninstall":
			if result.mode != "" {
				return result, fmt.Errorf("multiple mode flags specified")
			}
			result.mode = "uninstall"
		case "--status":
			if result.mode != "" {
				return result, fmt.Errorf("multiple mode flags specified")
			}
			result.mode = "status"
		case "-o", "--owner":
			if i+1 >= len(args) {
				return result, fmt.Errorf("%s requires a value", args[i])
			}
			i++
			result.owner = args[i]
		case "-s", "--socket":
			if i+1 >= len(args) {
				return result, fmt.Errorf("%s requires a value", args[i])
			}
			i++
			result.upstreamSocket = args[i]
		case "-l", "--listen":
			if i+1 >= len(args) {
				return result, fmt.Errorf("%s requires a value", args[i])
			}
			i++
			result.listenSocket = args[i]
		case "-a", "--allow-pubkeys":
			if i+1 >= len(args) {
				return result, fmt.Errorf("%s requires a value", args[i])
			}
			i++
			result.allowPubkeys = args[i]
		case "-f", "--allow-fingerprints":
			if i+1 >= len(args) {
				return result, fmt.Errorf("%s requires a value", args[i])
			}
			i++
			result.allowFingerprints = args[i]
		case "--help", "-h":
			printUsage()
			os.Exit(0)
		default:
			if len(args[i]) > 0 && args[i][0] == '-' {
				return result, fmt.Errorf("unknown flag: %s", args[i])
			}
			// positional argument → CLIENT (first one wins)
			if result.client == "" {
				result.client = args[i]
			} else {
				return result, fmt.Errorf("unexpected extra argument: %s", args[i])
			}
		}
	}
	return result, nil
}

func printUsage() {
	fmt.Fprintf(os.Stderr, `Usage: %s [flags] [CLIENT] [subcommand]

Positional:
  CLIENT          client user name or UID (required; env: SSH_PROXY_CLIENT)

Flags:
  -o, --owner              owner user name or UID (env: SSH_PROXY_OWNER)
  -s, --socket             upstream agent socket path (env: SSH_PROXY_SOCKET)
                           auto-detected if not set: 1Password, launchd ssh-agent
  -l, --listen             listen socket path (env: SSH_PROXY_LISTEN)
                           default: ~CLIENT/.ssh/ssh-agent-relay.sock
  -a, --allow-pubkeys      space-separated public key files (env: SSH_PROXY_ALLOW_KEYS)
  -f, --allow-fingerprints space-separated fingerprints (env: SSH_PROXY_ALLOW_FINGERPRINTS)
  --install                register with launchd
  --uninstall              remove from launchd
  --status                 show launchd registration status
  -h, --help               show this help

Environment:
  SSH_PROXY_CLIENT              client user (fallback for positional arg)
  SSH_PROXY_OWNER               owner user (fallback for -o)
  SSH_PROXY_SOCKET              upstream agent socket path (auto-detected if not set)
  SSH_PROXY_LISTEN              listen socket path (default: ~CLIENT/.ssh/ssh-agent-relay.sock)
  SSH_PROXY_ALLOW_KEYS          space-separated public key files
  SSH_PROXY_ALLOW_FINGERPRINTS space-separated fingerprints

Examples:
  %s hasegaw --install
  %s --install hasegaw
  %s -o hasegaw lapis --install
`, os.Args[0], os.Args[0], os.Args[0], os.Args[0])
}

func main() {
	log.SetFlags(log.LstdFlags | log.Lmicroseconds)
	log.SetOutput(os.Stdout)

	parsed, err := parseArgs(os.Args[1:])
	if err != nil {
		log.Fatalf("%v (use -h for help)", err)
	}

	// fill from environment
	if parsed.client == "" {
		parsed.client = os.Getenv("SSH_PROXY_CLIENT")
	}
	if parsed.owner == "" {
		parsed.owner = os.Getenv("SSH_PROXY_OWNER")
	}
	if parsed.owner == "" {
		parsed.owner = defaultOwner()
	}
	if parsed.upstreamSocket == "" {
		parsed.upstreamSocket = os.Getenv("SSH_PROXY_SOCKET")
	}
	if parsed.listenSocket == "" {
		parsed.listenSocket = os.Getenv("SSH_PROXY_LISTEN")
	}
	if parsed.allowPubkeys == "" {
		parsed.allowPubkeys = os.Getenv("SSH_PROXY_ALLOW_KEYS")
	}
	if parsed.allowFingerprints == "" {
		parsed.allowFingerprints = os.Getenv("SSH_PROXY_ALLOW_FINGERPRINTS")
	}

	if parsed.client == "" {
		log.Fatalf("CLIENT is required (positional arg or SSH_PROXY_CLIENT)")
	}

	if err := validateUserName(parsed.client, "CLIENT"); err != nil {
		log.Fatalf("%v", err)
	}
	if parsed.owner != "" {
		if err := validateUserName(parsed.owner, "OWNER"); err != nil {
			log.Fatalf("%v", err)
		}
	}

	switch parsed.mode {
	case "install", "uninstall", "status":
		if runtime.GOOS != "darwin" {
			log.Fatalf("%s is only supported on macOS", parsed.mode)
		}
		switch parsed.mode {
		case "install":
			if err := cmdInstall(parsed.client, parsed.owner, parsed.upstreamSocket, parsed.listenSocket, parsed.allowPubkeys, parsed.allowFingerprints); err != nil {
				log.Fatalf("install: %v", err)
			}
		case "uninstall":
			if err := cmdUninstall(parsed.client, parsed.owner); err != nil {
				log.Fatalf("uninstall: %v", err)
			}
		case "status":
			cmdStatus(parsed.client, parsed.owner)
		}
	case "":
		if err := run(parsed.client, parsed.owner, parsed.upstreamSocket, parsed.listenSocket, parsed.allowPubkeys, parsed.allowFingerprints); err != nil {
			log.Fatalf("%v", err)
		}
	default:
		log.Fatalf("unknown mode: %s", parsed.mode)
	}
}

func cmdInstall(client, owner, upstreamSocket, listenSocket, allowPubkeys, allowFingerprints string) error {
	cfg, err := config.Load(client, owner, upstreamSocket, listenSocket)
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}

	binPath, err := os.Executable()
	if err != nil {
		binPath = os.Args[0]
	}

	logDir := computeLogDir(runtime.GOOS, cfg.OwnerHome, binPath)

	opts := launchd.Options{
		Client:            client,
		Owner:             owner,
		Socket:            cfg.UpstreamSocket,
		Listen:            cfg.SocketPath,
		AllowPubkeys:      allowPubkeys,
		AllowFingerprints: allowFingerprints,
		BinaryPath:        binPath,
		ClientHome:        cfg.ClientHome,
		OwnerID:           cfg.OwnerID,
		LogDir:            logDir,
	}

	if err := launchd.Install(opts); err != nil {
		return err
	}

	label := launchd.Label(opts.Client, opts.Owner)
	log.Printf("installed: %s", label)
	return nil
}

func cmdUninstall(client, owner string) error {
	if client == "" || owner == "" {
		return fmt.Errorf("CLIENT and OWNER must be specified")
	}

	if err := launchd.Uninstall(client, owner); err != nil {
		// "not installed" is not an error, just inform the user
		if strings.Contains(err.Error(), "not installed") {
			log.Printf("%s", err)
			return nil
		}
		return err
	}

	label := launchd.Label(client, owner)
	log.Printf("uninstalled: %s", label)
	return nil
}

func cmdStatus(client, owner string) {
	if client == "" || owner == "" {
		log.Fatalf("CLIENT and OWNER must be specified")
	}

	label := launchd.Label(client, owner)
	if launchd.IsInstalled(client, owner) {
		log.Printf("%s: installed", label)
	} else {
		log.Printf("%s: not installed", label)
	}
}

func run(client, owner, upstreamSocket, listenSocket, allowPubkeys, allowFingerprints string) error {
	cfg, err := config.Load(client, owner, upstreamSocket, listenSocket)
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}

	log.Printf("client=%d (%s), owner=%d (%s)",
		cfg.ClientID, cfg.ClientHome,
		cfg.OwnerID, cfg.OwnerHome,
	)
	log.Printf("listen socket : %s", cfg.SocketPath)
	log.Printf("upstream socket: %s", cfg.UpstreamSocket)

	allowed := relay.NewAllowedKeys()
	if allowPubkeys != "" {
		if err := allowed.LoadKeys(allowPubkeys); err != nil {
			return fmt.Errorf("load allowed keys: %w", err)
		}
	}
	if allowFingerprints != "" {
		allowed.LoadFingerprints(allowFingerprints)
	}

	filtering := !allowed.IsEmpty()
	if filtering {
		log.Printf("key filtering enabled: %d pubkeys, %d fingerprints",
			allowed.AllowedPubkeys(), allowed.AllowedFingerprints())
	} else {
		log.Printf("key filtering disabled (byte relay mode)")
	}

	l, err := relay.CreateListenSocket(cfg.SocketPath, cfg.ClientID)
	if err != nil {
		return err
	}

	if err := dropPrivileges(cfg.OwnerID); err != nil {
		l.Close()
		return fmt.Errorf("drop privileges: %w", err)
	}

	log.Printf("privileges dropped, starting accept loop")

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	go func() {
		sig := <-sigCh
		log.Printf("signal %s received, shutting down", sig)
		l.Close()
	}()

	for {
		conn, err := l.AcceptUnix()
		if err != nil {
			return fmt.Errorf("accept: %w", err)
		}

		if filtering {
			go relay.RelayWithFilter(conn, cfg.UpstreamSocket, allowed)
		} else {
			go relay.Relay(conn, cfg.UpstreamSocket)
		}
	}
}

// defaultOwner returns the effective owner user name for privilege drop.
// Priority: SUDO_USER (original user under sudo) → current process user name.
func defaultOwner() string {
	if u := os.Getenv("SUDO_USER"); u != "" {
		return u
	}
	u, err := user.Current()
	if err != nil {
		return ""
	}
	return u.Username
}

// computeLogDir returns the log directory for launchd output.
// Darwin:  ~/Library/Logs/ssh-agent-relay/  (using owner user's home)
// Other:   <binary_dir>/logs/
func computeLogDir(goos, home, binPath string) string {
	if goos == "darwin" {
		return filepath.Join(home, "Library", "Logs", "ssh-agent-relay")
	}
	return filepath.Join(filepath.Dir(binPath), "logs")
}

// dropPrivileges drops root privileges to the given UID and its primary GID.
func dropPrivileges(targetUID int) error {
	runtime.LockOSThread()

	u, err := user.LookupId(strconv.Itoa(targetUID))
	if err != nil {
		return fmt.Errorf("lookup user uid=%d: %w", targetUID, err)
	}

	targetGID, err := strconv.Atoi(u.Gid)
	if err != nil {
		return fmt.Errorf("parse gid %s: %w", u.Gid, err)
	}

	// Clear supplementary groups before dropping privileges.
	if err := syscall.Setgroups(nil); err != nil {
		return fmt.Errorf("clear supplementary groups: %w", err)
	}

	if err := syscall.Setgid(targetGID); err != nil {
		return fmt.Errorf("setgid %d: %w", targetGID, err)
	}

	if err := syscall.Setuid(targetUID); err != nil {
		return fmt.Errorf("setuid %d: %w", targetUID, err)
	}

	if syscall.Geteuid() != targetUID {
		return fmt.Errorf(
			"privilege drop failed, expected uid=%d, got uid=%d",
			targetUID, syscall.Geteuid(),
		)
	}

	return nil
}

// validUserName matches allowed characters in a user name.
// Allows: digits, letters, dot, underscore, hyphen.
// UID-only values (all digits) are also valid.
var validUserName = regexp.MustCompile(`^[0-9a-zA-Z._-]+$`)

// validateUserName checks that the given name contains only allowed characters.
func validateUserName(name, label string) error {
	if !validUserName.MatchString(name) {
		return fmt.Errorf("invalid %s %q: only [0-9a-zA-Z._-] allowed", label, name)
	}
	return nil
}
