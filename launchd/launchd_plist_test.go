package launchd

import (
	"encoding/xml"
	"strings"
	"testing"
)

func TestGeneratePlistContainsSocketPaths(t *testing.T) {
	opts := Options{
		Client:     "alice",
		Owner:      "bob",
		Socket:     "/Users/bob/Library/Group Containers/2BUA8C4S2C.com.1password/t/agent.sock",
		Listen:     "/Users/alice/.ssh/ssh-agent-relay.sock",
		BinaryPath: "/usr/local/bin/ssh-agent-relay",
		LogFile:    "/Users/bob/Library/Logs/ssh-agent-relay/relay.log",
	}

	plist := GeneratePlist(opts)

	// Verify upstream socket (-s) is in ProgramArguments
	if !strings.Contains(plist, opts.Socket) {
		t.Errorf("plist missing upstream socket: %s", opts.Socket)
	}

	// Verify listen socket (-l) is in ProgramArguments
	if !strings.Contains(plist, opts.Listen) {
		t.Errorf("plist missing listen socket: %s", opts.Listen)
	}

	// Verify client and owner are in ProgramArguments
	if !strings.Contains(plist, opts.Client) {
		t.Errorf("plist missing client: %s", opts.Client)
	}
	if !strings.Contains(plist, opts.Owner) {
		t.Errorf("plist missing owner: %s", opts.Owner)
	}

	// Verify binary path is present
	if !strings.Contains(plist, opts.BinaryPath) {
		t.Errorf("plist missing binary path: %s", opts.BinaryPath)
	}

	// Verify log paths are present
	if !strings.Contains(plist, "<string>--log-file</string>") || !strings.Contains(plist, opts.LogFile) {
		t.Error("plist missing relay log argument")
	}
	if strings.Contains(plist, "StandardOutPath") || strings.Contains(plist, "StandardErrorPath") {
		t.Error("launchd must not open the relay log")
	}
}

func TestGeneratePlistProgramArgumentsOrder(t *testing.T) {
	opts := Options{
		Client:     "alice",
		Owner:      "bob",
		Socket:     "/path/to/upstream.sock",
		Listen:     "/path/to/listen.sock",
		BinaryPath: "/usr/bin/ssh-agent-relay",
		LogFile:    "/Users/bob/Library/Logs/ssh-agent-relay/relay.log",
	}

	plist := GeneratePlist(opts)

	// Verify the order: binary, client, -o, owner, -s, socket, -l, listen
	// Extract the <array> block
	start := strings.Index(plist, "<key>ProgramArguments</key>")
	if start == -1 {
		t.Fatal("missing ProgramArguments key")
	}
	end := strings.Index(plist[start:], "</array>")
	if end == -1 {
		t.Fatal("missing </array>")
	}
	arrayBlock := plist[start : start+end]

	// Verify argument order
	binaryIdx := strings.Index(arrayBlock, opts.BinaryPath)
	clientIdx := strings.Index(arrayBlock, opts.Client)
	ownerIdx := strings.Index(arrayBlock, opts.Owner)
	socketIdx := strings.Index(arrayBlock, opts.Socket)
	listenIdx := strings.Index(arrayBlock, opts.Listen)

	if binaryIdx == -1 || clientIdx == -1 || ownerIdx == -1 || socketIdx == -1 || listenIdx == -1 {
		t.Fatal("missing arguments in ProgramArguments")
	}

	if !(binaryIdx < clientIdx && clientIdx < ownerIdx && ownerIdx < socketIdx && socketIdx < listenIdx) {
		t.Errorf("arguments out of order: binary(%d) < client(%d) < owner(%d) < socket(%d) < listen(%d)",
			binaryIdx, clientIdx, ownerIdx, socketIdx, listenIdx)
	}

	// Verify -s comes before socket value, -l before listen value
	sFlagIdx := strings.Index(arrayBlock, "<string>-s</string>")
	lFlagIdx := strings.Index(arrayBlock, "<string>-l</string>")
	oFlagIdx := strings.Index(arrayBlock, "<string>-o</string>")

	if sFlagIdx == -1 || lFlagIdx == -1 || oFlagIdx == -1 {
		t.Fatal("missing flags in ProgramArguments")
	}

	if !(oFlagIdx < ownerIdx && sFlagIdx < socketIdx && lFlagIdx < listenIdx) {
		t.Error("flags should come before their values")
	}
}

func TestGeneratePlistXMLEscape(t *testing.T) {
	opts := Options{
		Client:     "alice<script>alert(1)</script>",
		Owner:      "bob&inject",
		Socket:     "/path/to/<evil>.sock",
		Listen:     "/path/to/\"listen\".sock",
		BinaryPath: "/usr/bin/ssh-agent-relay",
		LogFile:    "/Users/bob/Library/Logs/ssh-agent-relay/relay.log",
	}

	plist := GeneratePlist(opts)

	// Verify that raw XML-breaking characters are escaped
	if strings.Contains(plist, "<script>") {
		t.Error("plist contains unescaped <script> tag")
	}
	if strings.Contains(plist, "bob&inject") {
		t.Error("plist contains unescaped & character")
	}
	if strings.Contains(plist, "<evil>") {
		t.Error("plist contains unescaped <> in socket path")
	}
	if strings.Contains(plist, "\"listen\"") {
		t.Error("plist contains unescaped quotes in listen path")
	}

	// Verify that escaped versions are present
	if !strings.Contains(plist, "&lt;script&gt;") {
		t.Error("plist missing escaped script tags")
	}
	if !strings.Contains(plist, "bob&amp;inject") {
		t.Error("plist missing escaped ampersand")
	}
}

func TestGeneratePlistIsValidXML(t *testing.T) {
	opts := Options{
		Client:     "alice",
		Owner:      "bob",
		Socket:     "/path/to/upstream.sock",
		Listen:     "/path/to/listen.sock",
		BinaryPath: "/usr/bin/ssh-agent-relay",
		LogFile:    "/Users/bob/Library/Logs/ssh-agent-relay/relay.log",
	}

	plist := GeneratePlist(opts)

	// Try to decode as XML to verify it's valid
	decoder := xml.NewDecoder(strings.NewReader(plist))
	for {
		_, err := decoder.Token()
		if err != nil {
			if err.Error() == "EOF" {
				break
			}
			t.Fatalf("plist is not valid XML: %v\n%s", err, plist)
		}
	}
}

func TestGeneratePlistWithXSSInjection(t *testing.T) {
	// Test various XSS/injection attempts
	tests := []struct {
		name   string
		client string
		owner  string
	}{
		{"script tag", "<script>alert('xss')</script>", "bob"},
		{"html entity", "alice&bob", "charlie"},
		{"single quote", "alice' OR '1'='1", "bob"},
		{"null byte", "alice\x00bob", "bob"},
		{"path traversal", "../../../etc/passwd", "bob"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			opts := Options{
				Client:     tt.client,
				Owner:      tt.owner,
				Socket:     "/path/to/upstream.sock",
				Listen:     "/path/to/listen.sock",
				BinaryPath: "/usr/bin/ssh-agent-relay",
				LogFile:    "/Users/bob/Library/Logs/ssh-agent-relay/relay.log",
			}

			plist := GeneratePlist(opts)

			// Verify XML is still valid
			decoder := xml.NewDecoder(strings.NewReader(plist))
			for {
				_, err := decoder.Token()
				if err != nil {
					if err.Error() == "EOF" {
						break
					}
					t.Fatalf("plist is not valid XML with injection '%s': %v", tt.name, err)
				}
			}

			// Null bytes should be stripped
			if tt.name == "null byte" {
				if strings.Contains(plist, "\x00") {
					t.Error("plist contains null byte")
				}
				if !strings.Contains(plist, "alicebob") {
					t.Error("null byte not stripped from value")
				}
			}
		})
	}
}

func TestGeneratePlistWithAllowFlags(t *testing.T) {
	t.Run("with allow-pubkeys", func(t *testing.T) {
		opts := Options{
			Client:            "alice",
			Owner:             "bob",
			Socket:            "/path/to/upstream.sock",
			Listen:            "/path/to/listen.sock",
			AllowPubkeys:      "~/.ssh/id_ed25519.pub ~/.ssh/work.pub",
			AllowFingerprints: "",
			BinaryPath:        "/usr/bin/ssh-agent-relay",
			LogFile:           "/Users/bob/Library/Logs/ssh-agent-relay/relay.log",
		}

		plist := GeneratePlist(opts)

		// Verify -a flag and value are present
		if !strings.Contains(plist, "<string>-a</string>") {
			t.Error("plist missing -a flag")
		}
		if !strings.Contains(plist, "~/.ssh/id_ed25519.pub ~/.ssh/work.pub") {
			t.Error("plist missing allow-pubkeys value")
		}

		// Verify -f flag is NOT present
		if strings.Contains(plist, "<string>-f</string>") {
			t.Error("plist should not contain -f flag when empty")
		}

		// Verify XML is valid
		decoder := xml.NewDecoder(strings.NewReader(plist))
		for {
			_, err := decoder.Token()
			if err != nil {
				if err.Error() == "EOF" {
					break
				}
				t.Fatalf("plist is not valid XML: %v", err)
			}
		}
	})

	t.Run("with allow-fingerprint", func(t *testing.T) {
		opts := Options{
			Client:            "alice",
			Owner:             "bob",
			Socket:            "/path/to/upstream.sock",
			Listen:            "/path/to/listen.sock",
			AllowPubkeys:      "",
			AllowFingerprints: "SHA256:aaa SHA256:bbb",
			BinaryPath:        "/usr/bin/ssh-agent-relay",
			LogFile:           "/Users/bob/Library/Logs/ssh-agent-relay/relay.log",
		}

		plist := GeneratePlist(opts)

		// Verify -f flag and value are present
		if !strings.Contains(plist, "<string>-f</string>") {
			t.Error("plist missing -f flag")
		}
		if !strings.Contains(plist, "SHA256:aaa SHA256:bbb") {
			t.Error("plist missing allow-fingerprint value")
		}

		// Verify -a flag is NOT present
		if strings.Contains(plist, "<string>-a</string>") {
			t.Error("plist should not contain -a flag when empty")
		}

		// Verify XML is valid
		decoder := xml.NewDecoder(strings.NewReader(plist))
		for {
			_, err := decoder.Token()
			if err != nil {
				if err.Error() == "EOF" {
					break
				}
				t.Fatalf("plist is not valid XML: %v", err)
			}
		}
	})

	t.Run("with both allow flags", func(t *testing.T) {
		opts := Options{
			Client:            "alice",
			Owner:             "bob",
			Socket:            "/path/to/upstream.sock",
			Listen:            "/path/to/listen.sock",
			AllowPubkeys:      "~/.ssh/id_ed25519.pub",
			AllowFingerprints: "SHA256:temp",
			BinaryPath:        "/usr/bin/ssh-agent-relay",
			LogFile:           "/Users/bob/Library/Logs/ssh-agent-relay/relay.log",
		}

		plist := GeneratePlist(opts)

		// Verify both flags are present
		if !strings.Contains(plist, "<string>-a</string>") {
			t.Error("plist missing -a flag")
		}
		if !strings.Contains(plist, "<string>-f</string>") {
			t.Error("plist missing -f flag")
		}

		// Verify -a comes before -f
		aIdx := strings.Index(plist, "<string>-a</string>")
		fIdx := strings.Index(plist, "<string>-f</string>")
		if aIdx > fIdx {
			t.Error("-a flag should come before -f flag")
		}

		// Verify XML is valid
		decoder := xml.NewDecoder(strings.NewReader(plist))
		for {
			_, err := decoder.Token()
			if err != nil {
				if err.Error() == "EOF" {
					break
				}
				t.Fatalf("plist is not valid XML: %v", err)
			}
		}
	})

	t.Run("allow pubkeys with XML injection", func(t *testing.T) {
		opts := Options{
			Client:            "alice",
			Owner:             "bob",
			Socket:            "/path/to/upstream.sock",
			Listen:            "/path/to/listen.sock",
			AllowPubkeys:      "~/.ssh/id.pub <script>alert(1)</script>",
			AllowFingerprints: "",
			BinaryPath:        "/usr/bin/ssh-agent-relay",
			LogFile:           "/Users/bob/Library/Logs/ssh-agent-relay/relay.log",
		}

		plist := GeneratePlist(opts)

		// Verify XML is still valid
		decoder := xml.NewDecoder(strings.NewReader(plist))
		for {
			_, err := decoder.Token()
			if err != nil {
				if err.Error() == "EOF" {
					break
				}
				t.Fatalf("plist is not valid XML: %v", err)
			}
		}

		// Verify injection is escaped
		if strings.Contains(plist, "<script>") {
			t.Error("plist contains unescaped script tag in allow-pubkeys")
		}
		if !strings.Contains(plist, "&lt;script&gt;") {
			t.Error("plist missing escaped script tag in allow-pubkeys")
		}
	})

	t.Run("allow fingerprint with XML injection", func(t *testing.T) {
		opts := Options{
			Client:            "alice",
			Owner:             "bob",
			Socket:            "/path/to/upstream.sock",
			Listen:            "/path/to/listen.sock",
			AllowPubkeys:      "",
			AllowFingerprints: "SHA256:aaa&inject<script>",
			BinaryPath:        "/usr/bin/ssh-agent-relay",
			LogFile:           "/Users/bob/Library/Logs/ssh-agent-relay/relay.log",
		}

		plist := GeneratePlist(opts)

		// Verify XML is still valid
		decoder := xml.NewDecoder(strings.NewReader(plist))
		for {
			_, err := decoder.Token()
			if err != nil {
				if err.Error() == "EOF" {
					break
				}
				t.Fatalf("plist is not valid XML: %v", err)
			}
		}

		// Verify injection is escaped
		if strings.Contains(plist, "aaa&inject<script>") {
			t.Error("plist contains unescaped injection in allow-fingerprint")
		}
	})
}

func TestGeneratePlistWithServiceAccount(t *testing.T) {
	opts := Options{
		Client:      "hasegaw",
		Owner:       "502",
		UserName:    "ssh-agent-hasegaw",
		SocketGroup: "ssh-agent-clients",
		Socket:      "/Users/ssh-agent-hasegaw/private/agent.sock",
		Listen:      "/Users/ssh-agent-hasegaw/relay/agent.sock",
		BinaryPath:  "/usr/local/bin/ssh-agent-relay",
		LogFile:     "/Users/ssh-agent-hasegaw/logs/relay.log",
		SignHook:    "/Users/ssh-agent-hasegaw/hooks/sign & notify.sh",
	}
	plist := GeneratePlist(opts)
	for _, want := range []string{
		"<key>UserName</key>\n\t<string>ssh-agent-hasegaw</string>",
		"<key>GroupName</key>\n\t<string>ssh-agent-clients</string>",
		"<string>--socket-group</string>\n\t\t<string>ssh-agent-clients</string>",
		"<string>--sign-hook</string>\n\t\t<string>/Users/ssh-agent-hasegaw/hooks/sign &amp; notify.sh</string>",
		"<key>KeepAlive</key>\n\t<true/>",
	} {
		if !strings.Contains(plist, want) {
			t.Errorf("missing %q in plist", want)
		}
	}
}
