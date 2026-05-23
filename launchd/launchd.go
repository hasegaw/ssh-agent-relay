package launchd

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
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
	ClientHome        string
	OwnerID           int
	LogDir            string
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

	stdoutLog := filepath.Join(opts.LogDir, label+".stdout.log")
	stderrLog := filepath.Join(opts.LogDir, label+".stderr.log")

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

	plist := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
\t<key>Label</key>
\t<string>%s</string>

\t<key>ProgramArguments</key>
\t<array>
\t%s
\t</array>

\t<key>RunAtLoad</key>
\t<true/>

\t<key>KeepAlive</key>
\t<true/>

\t<key>StandardOutPath</key>
\t<string>%s</string>

\t<key>StandardErrorPath</key>
\t<string>%s</string>
</dict>
</plist>
`, xmlEscape(label), args.String(), xmlEscape(stdoutLog), xmlEscape(stderrLog))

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

	if err := os.MkdirAll(opts.LogDir, 0700); err != nil {
		return fmt.Errorf("create log dir: %w", err)
	}
	if err := os.Chown(opts.LogDir, opts.OwnerID, 0); err != nil {
		return fmt.Errorf("chown log dir: %w", err)
	}

	plistPath := PlistPath(opts.Client, opts.Owner)
	xml := GeneratePlist(opts)

	if err := os.WriteFile(plistPath, []byte(xml), 0644); err != nil {
		return fmt.Errorf("write plist: %w", err)
	}

	cmd := exec.Command("launchctl", "load", plistPath)
	if out, err := cmd.CombinedOutput(); err != nil {
		if !strings.Contains(string(out), "Already") {
			os.Remove(plistPath)
			return fmt.Errorf("launchctl load: %w (output: %s)", err, string(out))
		}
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

	cmd := exec.Command("launchctl", "bootout", fmt.Sprintf("domain/autocg/%s", label))
	if out, err := cmd.CombinedOutput(); err != nil {
		cmd2 := exec.Command("launchctl", "unload", plistPath)
		if out2, err2 := cmd2.CombinedOutput(); err2 != nil {
			if !strings.Contains(string(out2), "No such") &&
				!strings.Contains(string(out), "Operation not permitted") {
				return fmt.Errorf("launchctl unload: %w (bootout: %s, unload: %s)",
					err2, string(out), string(out2))
			}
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
