package launchd

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"
)

const (
	Domain = "jp.wyrm.hasegaw"
	App    = "ssh-agent-relay"
)

// Options holds the parameters for launchd job generation.
type Options struct {
	Client            string
	Owner             string
	Socket            string // upstream agent socket
	Listen            string // listen socket for clients
	AllowPubkeys      string // space-separated public key files
	AllowFingerprints string // space-separated fingerprints
	BinaryPath        string
	UserName          string // launchd service account for non-root mode
	SocketGroup       string // primary group for non-root mode
	LogFile           string // opened by the relay after privilege setup
	SignHook          string // shell script run by the relay after privilege setup
	SignHookTimeout   time.Duration
}

// Label returns the unique launchd job label.
// Format: jp.wyrm.hasegaw.ssh-agent-relay.<client>-<owner>
func Label(client, owner string) string {
	return fmt.Sprintf("%s.%s.%s-%s", Domain, App, client, owner)
}

// PlistPath returns the path to the plist file in /Library/LaunchDaemons/.
func PlistPath(client, owner string) string {
	return fmt.Sprintf("/Library/LaunchDaemons/%s.plist", Label(client, owner))
}

// GeneratePlist creates the XML content for the launchd job.
func GeneratePlist(opts Options) string {
	label := Label(opts.Client, opts.Owner)

	// Build ProgramArguments array
	var args strings.Builder
	args.WriteString("\t\t<string>")
	args.WriteString(xmlEscape(opts.BinaryPath))
	args.WriteString("</string>\n\t\t<string>")
	args.WriteString(xmlEscape(opts.Client))
	args.WriteString("</string>\n\t\t<string>-o</string>\n\t\t<string>")
	args.WriteString(xmlEscape(opts.Owner))
	args.WriteString("</string>\n\t\t<string>-s</string>\n\t\t<string>")
	args.WriteString(xmlEscape(opts.Socket))
	args.WriteString("</string>\n\t\t<string>-l</string>\n\t\t<string>")
	args.WriteString(xmlEscape(opts.Listen))
	args.WriteString("</string>")

	if opts.AllowPubkeys != "" {
		args.WriteString("\n\t\t<string>-a</string>\n\t\t<string>")
		args.WriteString(xmlEscape(opts.AllowPubkeys))
		args.WriteString("</string>")
	}
	if opts.AllowFingerprints != "" {
		args.WriteString("\n\t\t<string>-f</string>\n\t\t<string>")
		args.WriteString(xmlEscape(opts.AllowFingerprints))
		args.WriteString("</string>")
	}
	if opts.SocketGroup != "" {
		fmt.Fprintf(&args, "\n\t\t<string>--socket-group</string>\n\t\t<string>%s</string>", xmlEscape(opts.SocketGroup))
	}
	if opts.LogFile != "" {
		fmt.Fprintf(&args, "\n\t\t<string>--log-file</string>\n\t\t<string>%s</string>", xmlEscape(opts.LogFile))
	}

	if opts.SignHook != "" {
		fmt.Fprintf(&args, "\n\t\t<string>--sign-hook</string>\n\t\t<string>%s</string>", xmlEscape(opts.SignHook))
		if opts.SignHookTimeout != 0 {
			fmt.Fprintf(&args, "\n\t\t<string>--sign-hook-timeout</string>\n\t\t<string>%s</string>", opts.SignHookTimeout)
		}
	}

	var credentials string
	if opts.UserName != "" {
		credentials = fmt.Sprintf("\t<key>UserName</key>\n\t<string>%s</string>\n\n", xmlEscape(opts.UserName))
	}
	if opts.SocketGroup != "" {
		credentials += fmt.Sprintf("\t<key>GroupName</key>\n\t<string>%s</string>\n\n", xmlEscape(opts.SocketGroup))
	}

	plist := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
\t<key>Label</key>
\t<string>%s</string>

%s\t<key>ProgramArguments</key>
\t<array>
\t%s
\t</array>

\t<key>RunAtLoad</key>
\t<true/>

\t<key>KeepAlive</key>
\t<true/>
</dict>
</plist>
`, xmlEscape(label), credentials, args.String())

	return strings.ReplaceAll(plist, `\t`, "\t")
}

func xmlEscape(s string) string {
	var buf bytes.Buffer
	for _, r := range s {
		switch r {
		case 0:
			// Skip null bytes (invalid in XML)
		case '&':
			buf.WriteString("&amp;")
		case '<':
			buf.WriteString("&lt;")
		case '>':
			buf.WriteString("&gt;")
		case '"':
			buf.WriteString("&quot;")
		case '\'':
			buf.WriteString("&apos;")
		default:
			buf.WriteRune(r)
		}
	}
	return buf.String()
}

// Install generates the plist and registers it with launchd.
// If the job is already installed, it uninstalls first.
func Install(opts Options) error {
	if runtime.GOOS != "darwin" {
		return fmt.Errorf("launchd is only supported on macOS")
	}

	// Uninstall first if already installed
	if IsInstalled(opts.Client, opts.Owner) {
		if err := Uninstall(opts.Client, opts.Owner); err != nil {
			return fmt.Errorf("uninstall existing job: %w", err)
		}
	}

	plistPath := PlistPath(opts.Client, opts.Owner)
	file, err := os.OpenFile(plistPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0644)
	if err != nil {
		return fmt.Errorf("create plist: %w", err)
	}
	_, writeErr := file.WriteString(GeneratePlist(opts))
	if err := errors.Join(writeErr, file.Close()); err != nil {
		return errors.Join(fmt.Errorf("write plist: %w", err), os.Remove(plistPath))
	}
	cmd := exec.Command("launchctl", "bootstrap", "system", plistPath)
	if out, err := cmd.CombinedOutput(); err != nil {
		return errors.Join(fmt.Errorf("launchctl bootstrap: %w (output: %s)", err, out), os.Remove(plistPath))
	}

	return nil
}

// Uninstall removes the launchd job and plist file.
func Uninstall(client, owner string) error {
	if runtime.GOOS != "darwin" {
		return fmt.Errorf("launchd is only supported on macOS")
	}

	label := Label(client, owner)
	plistPath := PlistPath(client, owner)

	// Check if plist exists before attempting removal
	_, statErr := os.Stat(plistPath)
	if statErr != nil && os.IsNotExist(statErr) {
		return fmt.Errorf("not installed: %s does not exist", plistPath)
	}

	target := "system/" + label
	cmd := exec.Command("launchctl", "bootout", target)
	if out, err := cmd.CombinedOutput(); err != nil {
		// A plist can exist even if its service is no longer loaded.
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) || exitErr.ExitCode() != 3 {
			return fmt.Errorf("launchctl bootout: %w (output: %s)", err, out)
		}
	}

	if err := os.Remove(plistPath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove plist: %w", err)
	}

	return nil
}

// IsInstalled checks whether the launchd job is currently loaded.
func IsInstalled(client, owner string) bool {
	if runtime.GOOS != "darwin" {
		return false
	}

	plistPath := PlistPath(client, owner)
	_, err := os.Stat(plistPath)
	return err == nil
}
