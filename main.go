package main

import (
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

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
	socketGroup       string // --socket-group enables non-root mode
	signHook          string // --sign-hook is invoked as the agent owner
	signHookTimeout   time.Duration
	logFile           string // --log-file is opened after privilege setup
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
		case "--socket-group":
			if i+1 >= len(args) || args[i+1] == "" {
				return result, fmt.Errorf("%s requires a group name", args[i])
			}
			i++
			result.socketGroup = args[i]
		case "--sign-hook":
			if i+1 >= len(args) || args[i+1] == "" {
				return result, fmt.Errorf("%s requires a script path", args[i])
			}
			i++
			result.signHook = args[i]
		case "--sign-hook-timeout":
			if i+1 >= len(args) {
				return result, fmt.Errorf("%s requires a duration", args[i])
			}
			i++
			timeout, err := time.ParseDuration(args[i])
			if err != nil || timeout <= 0 {
				return result, fmt.Errorf("%s requires a positive duration such as 15s", args[i-1])
			}
			result.signHookTimeout = timeout
		case "--log-file":
			if i+1 >= len(args) || args[i+1] == "" {
				return result, fmt.Errorf("%s requires a path", args[i])
			}
			i++
			result.logFile = args[i]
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
                           required for run and install
  --socket-group           run as the non-root owner and share the socket with this group
  --log-file               append logs to this absolute path as the agent owner
  --sign-hook              notify this absolute shell script path of signing waits and results
  --sign-hook-timeout      maximum time allowed for a hook invocation (default 5s)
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
  SSH_PROXY_LISTEN              listen socket path
  SSH_PROXY_ALLOW_KEYS          space-separated public key files
  SSH_PROXY_ALLOW_FINGERPRINTS space-separated fingerprints

Examples:
  %s hasegaw -o ssh-agent-hasegaw -s /path/to/agent.sock -l /path/to/relay.sock --socket-group ssh-agent-clients --install
`, os.Args[0], os.Args[0])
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
			if err := cmdInstall(parsed); err != nil {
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
		if err := run(parsed); err != nil {
			log.Fatalf("%v", err)
		}
	default:
		log.Fatalf("unknown mode: %s", parsed.mode)
	}
}

func loadRelayConfig(args cliArgs) (*config.Config, *user.Group, error) {
	if args.listenSocket == "" {
		return nil, nil, fmt.Errorf("specify the real listen socket with -l")
	}
	if args.logFile != "" && !filepath.IsAbs(args.logFile) {
		return nil, nil, fmt.Errorf("--log-file requires an absolute path")
	}
	if args.signHook != "" && !filepath.IsAbs(args.signHook) {
		return nil, nil, fmt.Errorf("--sign-hook requires an absolute script path")
	}
	if args.signHookTimeout != 0 && args.signHook == "" {
		return nil, nil, fmt.Errorf("--sign-hook-timeout requires --sign-hook")
	}
	cfg, err := config.Load(args.client, args.owner, args.upstreamSocket, args.listenSocket)
	if err != nil {
		return nil, nil, fmt.Errorf("load config: %w", err)
	}
	if args.signHook != "" && cfg.OwnerID == 0 {
		return nil, nil, fmt.Errorf("--sign-hook requires a non-root agent owner")
	}
	upstreamPath, err := filepath.Abs(cfg.UpstreamSocket)
	if err != nil {
		return nil, nil, fmt.Errorf("resolve upstream path: %w", err)
	}
	if upstreamPath == cfg.SocketPath {
		return nil, nil, fmt.Errorf("listen and upstream sockets must differ")
	}
	if args.socketGroup == "" {
		return cfg, nil, relay.ValidateListenPath(cfg.SocketPath, 0)
	}
	if cfg.OwnerID == 0 {
		return nil, nil, fmt.Errorf("--socket-group requires a non-root agent owner")
	}
	group, err := user.LookupGroup(args.socketGroup)
	if err != nil {
		return nil, nil, fmt.Errorf("lookup socket group: %w", err)
	}
	return cfg, group, relay.ValidateListenPath(cfg.SocketPath, cfg.OwnerID)
}

func cmdInstall(args cliArgs) error {
	cfg, group, err := loadRelayConfig(args)
	if err != nil {
		return err
	}
	if cfg.OwnerID == 0 {
		return fmt.Errorf("launchd installation requires a non-root agent owner")
	}
	binPath, err := os.Executable()
	if err != nil {
		return fmt.Errorf("find relay executable: %w", err)
	}
	logFile := args.logFile
	if logFile == "" {
		label := launchd.Label(args.client, args.owner)
		logFile = filepath.Join(cfg.OwnerHome, "Library", "Logs", "ssh-agent-relay", label+".log")
	}
	opts := launchd.Options{
		Client:            args.client,
		Owner:             args.owner,
		Socket:            cfg.UpstreamSocket,
		Listen:            cfg.SocketPath,
		AllowPubkeys:      args.allowPubkeys,
		AllowFingerprints: args.allowFingerprints,
		BinaryPath:        binPath,
		LogFile:           logFile,
		SignHook:          args.signHook,
		SignHookTimeout:   args.signHookTimeout,
	}
	if group != nil {
		owner, err := user.LookupId(strconv.Itoa(cfg.OwnerID))
		if err != nil {
			return fmt.Errorf("lookup agent owner for launchd: %w", err)
		}
		opts.UserName = owner.Username
		opts.SocketGroup = group.Name
	} else if err := validateRootExecutable(binPath); err != nil {
		return err
	}

	if err := launchd.Install(opts); err != nil {
		return err
	}
	log.Printf("installed: %s", launchd.Label(opts.Client, opts.Owner))
	return nil
}

func validateRootExecutable(path string) error {
	if err := relay.ValidateListenPath(path, 0); err != nil {
		return fmt.Errorf("root launchd job requires a root-controlled executable path: %w", err)
	}
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("inspect relay executable: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode()&0022 != 0 || info.Sys().(*syscall.Stat_t).Uid != 0 {
		return fmt.Errorf("root launchd job requires a root-owned executable that other users cannot modify")
	}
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

func run(args cliArgs) error {
	cfg, group, err := loadRelayConfig(args)
	if err != nil {
		return err
	}

	allowed := relay.NewAllowedKeys()
	if args.allowPubkeys != "" {
		if err := allowed.LoadKeys(args.allowPubkeys); err != nil {
			return fmt.Errorf("load allowed keys: %w", err)
		}
	}
	allowed.LoadFingerprints(args.allowFingerprints)
	filtering := !allowed.IsEmpty()
	if !filtering && (args.allowPubkeys != "" || args.allowFingerprints != "") {
		return fmt.Errorf("key filtering requested without any keys or fingerprints")
	}

	var l *net.UnixListener
	if group != nil {
		if os.Geteuid() != cfg.OwnerID {
			return fmt.Errorf("--socket-group requires running as the agent owner (uid %d)", cfg.OwnerID)
		}
		groupID, parseErr := strconv.Atoi(group.Gid)
		if parseErr != nil {
			return fmt.Errorf("parse socket group ID: %w", parseErr)
		}
		l, err = relay.CreateGroupListenSocket(cfg.SocketPath, groupID)
	} else {
		if os.Geteuid() != 0 {
			return fmt.Errorf("client-owned socket requires root at startup; use --socket-group to run as the agent owner")
		}
		l, err = relay.CreateListenSocket(cfg.SocketPath, cfg.ClientID)
	}
	if err != nil {
		return err
	}
	defer l.Close()

	if group == nil {
		if err := dropPrivileges(cfg.OwnerID); err != nil {
			return fmt.Errorf("drop privileges: %w", err)
		}
	}
	if args.logFile != "" {
		f, err := openLog(args.logFile)
		if err != nil {
			return err
		}
		defer func() {
			log.SetOutput(os.Stdout)
			f.Close()
		}()
		log.SetOutput(f)
	}
	var hook *relay.SignHook
	if args.signHook != "" {
		runningHook, stop, err := relay.StartSignHookWithTimeout(args.signHook, cfg.OwnerHome, args.signHookTimeout)
		if err != nil {
			return err
		}
		hook = runningHook
		defer stop()
	}
	log.Printf("client uid=%d, owner uid=%d, listen=%s, upstream=%s, filtering=%t",
		cfg.ClientID, cfg.OwnerID, cfg.SocketPath, cfg.UpstreamSocket, filtering)

	sigCh := make(chan os.Signal, 1)
	done := make(chan struct{})
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(sigCh)
	defer close(done)
	go func() {
		select {
		case sig := <-sigCh:
			log.Printf("signal %s received, shutting down", sig)
			l.Close()
		case <-done:
		}
	}()

	for {
		conn, err := l.AcceptUnix()
		if errors.Is(err, net.ErrClosed) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("accept: %w", err)
		}

		go relay.RelayWithHook(conn, cfg.UpstreamSocket, allowed, hook)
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

func openLog(path string) (*os.File, error) {
	if os.Geteuid() == 0 {
		return nil, fmt.Errorf("relay log must be opened as the non-root agent owner")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, fmt.Errorf("create relay log directory: %w", err)
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0600)
	if err != nil {
		return nil, fmt.Errorf("open relay log: %w", err)
	}
	info, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, fmt.Errorf("inspect relay log: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode()&0077 != 0 || int(info.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() {
		f.Close()
		return nil, fmt.Errorf("relay log must be a private regular file owned by the agent owner")
	}
	return f, nil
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
