package config

import (
	"strings"
	"testing"
)

// The deployment's address is required, and its absence has to be reported
// as a CONFIGURATION problem.
//
// ⚠️ It used to have a default, and that default was a real deployment's
// address: a copy of this server pointed at somebody else's bastion, and
// the failure looked like "the bastion is down" rather than "this was
// never configured". So the default is gone, and the message says what to
// set — the person reading it is an operator wiring a server up, not a
// developer reading a stack trace.
func TestTheDeploymentAddressIsRequired(t *testing.T) {
	t.Setenv("JUMPSERVER_URL", "")
	t.Setenv("JUMPSERVER_TOKEN", "some-token")

	_, err := Load()
	if err == nil {
		t.Fatal("Load() accepted a missing JUMPSERVER_URL")
	}
	if !strings.Contains(err.Error(), "JUMPSERVER_URL") {
		t.Errorf("the error does not name the variable to set: %v", err)
	}
	// The message must be actionable: it says what the value looks like.
	if !strings.Contains(err.Error(), "https://") {
		t.Errorf("the error does not show what the value looks like: %v", err)
	}
}

// A configured deployment loads, and the trailing slash is gone (the client
// appends /api/v1 itself).
func TestTheConfiguredDeploymentLoads(t *testing.T) {
	t.Setenv("JUMPSERVER_URL", "https://jumpserver.example.com/")
	t.Setenv("JUMPSERVER_TOKEN", "some-token")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() failed: %v", err)
	}
	if cfg.BaseURL != "https://jumpserver.example.com" {
		t.Errorf("BaseURL = %q, want the trailing slash removed", cfg.BaseURL)
	}
}

// The address is checked BEFORE the credential, so an operator who has set
// neither is told about the address first — it is the one that has no
// fallback form at all.
func TestTheAddressIsCheckedBeforeTheCredential(t *testing.T) {
	t.Setenv("JUMPSERVER_URL", "")
	t.Setenv("JUMPSERVER_TOKEN", "")
	t.Setenv("JUMPSERVER_USERNAME", "")
	t.Setenv("JUMPSERVER_PASSWORD", "")

	_, err := Load()
	if err == nil {
		t.Fatal("Load() accepted a missing JUMPSERVER_URL")
	}
	if !strings.Contains(err.Error(), "JUMPSERVER_URL") {
		t.Errorf("the error does not name the address first: %v", err)
	}
}

// JUMPSERVER_VERSION accepts a bare generation, an exact release (including
// the deployment's own spelling), or auto — and refuses anything else at
// start-up. The exact release is what lets the capability table know a
// deployment is 5.3.0 rather than just v5.
func TestVersionSettingAcceptsExactReleases(t *testing.T) {
	t.Setenv("JUMPSERVER_URL", "https://jumpserver.example.com")
	t.Setenv("JUMPSERVER_TOKEN", "some-token")
	for _, tc := range []struct{ in, want string }{
		{"v5.3.0", "v5.3.0"},
		{"V5.2.1-CE", "v5.2.1-ce"},
		{"v4", "v4"},
		{"auto", "auto"},
	} {
		t.Setenv("JUMPSERVER_VERSION", tc.in)
		cfg, err := Load()
		if err != nil {
			t.Errorf("Load with JUMPSERVER_VERSION=%q: %v", tc.in, err)
			continue
		}
		if cfg.Version != tc.want {
			t.Errorf("Version = %q, want %q", cfg.Version, tc.want)
		}
	}
	t.Setenv("JUMPSERVER_VERSION", "v3.0.0")
	if _, err := Load(); err == nil {
		t.Fatal("Load accepted JUMPSERVER_VERSION=v3.0.0")
	}
}
