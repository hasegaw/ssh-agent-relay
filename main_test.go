package main

import "testing"

func TestValidateUserName(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		wantErr bool
	}{
		{"simple username", "hasegaw", false},
		{"with dots", "john.doe", false},
		{"with underscore", "john_doe", false},
		{"with hyphen", "john-doe", false},
		{"with digits", "user123", false},
		{"mixed valid chars", "john.doe_123-test", false},
		{"all digits (UID)", "501", false},
		{"all digits (UID)", "0", false},
		{"single letter", "a", false},
		{"single digit", "9", false},
		{"empty string", "", true},
		{"contains space", "john doe", true},
		{"contains slash", "hasegaw/lapis", true},
		{"contains backslash", "user\\name", true},
		{"contains semicolon", "user;echo pwned", true},
		{"contains pipe", "user|cat /etc/passwd", true},
		{"contains dollar", "$USER", true},
		{"contains backtick", "`id`", true},
		{"contains newline", "user\nname", true},
		{"contains tab", "user\tname", true},
		{"contains null byte", "user\x00name", true},
		{"contains ampersand", "user&flag", true},
		{"contains angle bracket", "user<inject", true},
		{"contains quote", "user'name", true},
		{"contains double quote", "user\"inject", true},
		{"unicode", "用户", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateUserName(tt.input, "TEST")
			if (err != nil) != tt.wantErr {
				t.Errorf("validateUserName(%q) error = %v, wantErr %v", tt.input, err, tt.wantErr)
			}
		})
	}
}
