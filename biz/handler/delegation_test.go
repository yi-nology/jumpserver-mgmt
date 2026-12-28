package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/yi-nology/jumpserver-kit/pkg/jmsapi"
	"github.com/yi-nology/jumpserver-kit/pkg/reg"
	"github.com/yi-nology/jumpserver-kit/pkg/testsupport"
	"github.com/yi-nology/jumpserver-mgmt/internal/repository"
	"github.com/yi-nology/jumpserver-mgmt/internal/service/policy"
)

// The delegation tool can call ANY endpoint with ANY method, so the method is
// what decides whether the call changes anything.
//
// It is the tool an operator reaches for when the long-lived token should
// not stay reachable — deletes, permission changes, account resets — which
// is exactly why a write through it has to be confirmed.
func TestDelegationCallBlocksAWriteWithoutConfirmation(t *testing.T) {
	// A client that cannot reach anything: the refusal has to happen before
	// the delegation is set up, so the answer must not depend on it.
	c := repository.NewBase("http://127.0.0.1:1", "t", nil)
	cs := testsupport.NewSession(t, "delegation-test", reg.Options{Policy: policy.Table},
		func(r *reg.Registry) { RegisterDelegationTools(r, c) })

	for _, method := range []string{"POST", "PATCH", "PUT", "DELETE"} {
		out := testsupport.CallToolJSON(t, cs, "jms_delegation_call",
			map[string]any{"method": method, "path": "/assets/assets/"})
		if out["blocked"] == nil {
			t.Errorf("%s was not blocked: %v", method, out)
		}
	}
}

// A read does not need a confirmation — that is the whole point of the rule
// being about the method.
func TestDelegationCallLetsAReadThrough(t *testing.T) {
	c := repository.NewBase("http://127.0.0.1:1", "t", nil)
	cs := testsupport.NewSession(t, "delegation-test", reg.Options{Policy: policy.Table},
		func(r *reg.Registry) { RegisterDelegationTools(r, c) })

	// A GET is not blocked: it fails later, on the delegation not being
	// configured — which is a different answer, and an error rather than a
	// refusal. So this one reads the result itself instead of insisting on
	// a successful call.
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{
		Name:      "jms_delegation_call",
		Arguments: map[string]any{"method": "GET", "path": "/assets/assets/"},
	})
	if err != nil {
		t.Fatalf("call: %v", err)
	}
	text := testsupport.ToolText(t, res)
	var out map[string]any
	if err := json.Unmarshal([]byte(text), &out); err == nil && out["blocked"] != nil {
		t.Errorf("a read was blocked: %s", text)
	}
}

// ------------------------------------------------------------------------
// #36 / #43: the method allowlist, path traversal, and the probe's asset.

func callDelegationRaw(t *testing.T, cs *mcp.ClientSession, args map[string]any) (bool, string) {
	t.Helper()
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "jms_delegation_call", Arguments: args})
	if err != nil {
		t.Fatalf("call: %v", err)
	}
	return res.IsError, testsupport.ToolText(t, res)
}

// Only the standard REST methods may spend a delegation credential. TRACE,
// CONNECT and friends are not operations the bastion exposes here, and
// forwarding them gave a caller a way to probe what else the front end does.
func TestDelegationCallRefusesMethodsOutsideTheAllowlist(t *testing.T) {
	c := repository.NewBase("http://127.0.0.1:1", "t", nil)
	cs := testsupport.NewSession(t, "delegation-test", reg.Options{Policy: policy.Table},
		func(r *reg.Registry) { RegisterDelegationTools(r, c) })

	for _, method := range []string{"TRACE", "CONNECT", "PROPFIND", "MKCOL"} {
		isErr, text := callDelegationRaw(t, cs, map[string]any{"method": method, "path": "/assets/assets/", "confirm": true})
		if !isErr {
			t.Errorf("%s was not refused: %s", method, text)
			continue
		}
		if !strings.Contains(text, "not allowed") {
			t.Errorf("%s was refused for the wrong reason: %s", method, text)
		}
	}
}

// The API path is under /api/v1: a ".." segment, a backslash, a control
// character or an absolute URL must be refused before a credential is minted,
// otherwise the signed path and what Django resolves can disagree and walk out
// of the /api/v1 namespace.
func TestDelegationCallRefusesPathTraversalAndAbsoluteURLs(t *testing.T) {
	c := repository.NewBase("http://127.0.0.1:1", "t", nil)
	cs := testsupport.NewSession(t, "delegation-test", reg.Options{Policy: policy.Table},
		func(r *reg.Registry) { RegisterDelegationTools(r, c) })

	bad := []string{
		"/../../admin/secret",
		"/assets/../users/users/",
		"/assets/./users/users/",
		"/assets/..",
		"/assets\\users",
		"/assets/assets/\x00",
		"http://evil.example/api/v1/assets/assets/",
		"//evil.example/assets/assets/",
		"/assets/assets/?x=1",
		"/assets/%2e%2e/users/users/",
		"/assets/%2e%2e%2fusers/users/",
	}
	for _, path := range bad {
		isErr, text := callDelegationRaw(t, cs, map[string]any{"method": "GET", "path": path})
		if !isErr {
			t.Errorf("path %q was not refused: %s", path, text)
			continue
		}
		if !strings.Contains(text, "invalid path") {
			t.Errorf("path %q was refused for the wrong reason: %s", path, text)
		}
	}
}

// A plain relative path under the API prefix is still accepted (and only the
// delegation wiring stops it, not the path check).
func TestDelegationCallAcceptsAPlainPath(t *testing.T) {
	c := repository.NewBase("http://127.0.0.1:1", "t", nil)
	cs := testsupport.NewSession(t, "delegation-test", reg.Options{Policy: policy.Table},
		func(r *reg.Registry) { RegisterDelegationTools(r, c) })

	isErr, text := callDelegationRaw(t, cs, map[string]any{"method": "GET", "path": "/assets/assets/"})
	if !isErr {
		t.Fatalf("expected the unconfigured delegation to stop the call: %s", text)
	}
	if strings.Contains(text, "invalid path") || strings.Contains(text, "not allowed") {
		t.Errorf("a plain path was refused by the input check: %s", text)
	}
}

// The probe is a generic end-to-end check of the delegation scheme: it lists
// assets with a delegated credential and must not require any particular
// asset to exist on the deployment.
func TestDelegationProbeDoesNotRequireAParticularAsset(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/api/v1/assets/assets/" {
			_, _ = w.Write([]byte(`[{"id":"a-1","name":"box-a","address":"10.0.0.1"}]`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()
	jc := jmsapi.New(jmsapi.Options{BaseURL: srv.URL, Token: "t", Version: "v5"})
	c := &repository.Client{
		Client:             jc,
		DelegationSecret:   []byte("secret"),
		DelegationUserID:   "u-ai",
		DelegationOrgID:    "o-1",
		DelegationKeyID:    jmsapi.DefaultDelegationKeyID,
		DelegationIssuer:   jmsapi.DefaultDelegationIssuer,
		DelegationAudience: jmsapi.DefaultDelegationAudience,
	}
	cs := testsupport.NewSession(t, "delegation-test", reg.Options{Policy: policy.Table},
		func(r *reg.Registry) { RegisterDelegationTools(r, c) })

	out := testsupport.CallToolJSON(t, cs, "jms_delegation_probe", map[string]any{})
	checks, _ := out["checks"].([]any)
	if len(checks) == 0 {
		t.Fatalf("the probe returned no checks: %v", out)
	}
}
