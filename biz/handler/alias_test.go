package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/yi-nology/jumpserver-kit/pkg/reg"
	"github.com/yi-nology/jumpserver-kit/pkg/testsupport"
	"github.com/yi-nology/jumpserver-mgmt/internal/repository"
	"github.com/yi-nology/jumpserver-mgmt/internal/service/policy"
)

// Parameter naming in the catalogue is converging on one spelling per concept:
// asset (single asset), session_id (one session), secret (asset-account
// credential). These tests pin the legacy aliases so existing callers keep
// working, and pin the conflict refusal so two different values are never
// silently collapsed into one.

func TestResolveAlias(t *testing.T) {
	for _, tc := range []struct {
		name, a, b, want string
		wantErr          bool
	}{
		{name: "canonical only", a: "x", want: "x"},
		{name: "alias only", b: "y", want: "y"},
		{name: "both equal", a: "z", b: "z", want: "z"},
		{name: "neither", want: ""},
		{name: "conflict", a: "x", b: "y", wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := resolveAlias("canonical", tc.a, "alias", tc.b)
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tc.wantErr)
			}
			if got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

type aliasFake struct {
	sync.Mutex
	requests   []aliasRequest
	hasAccount bool
}

type aliasRequest struct {
	method string
	path   string
	query  string
	body   map[string]any
}

func (f *aliasFake) snapshot() []aliasRequest {
	f.Lock()
	defer f.Unlock()
	return append([]aliasRequest(nil), f.requests...)
}

func (f *aliasFake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	var body map[string]any
	if r.Method == http.MethodPost || r.Method == http.MethodPatch {
		_ = json.NewDecoder(r.Body).Decode(&body)
	}
	f.Lock()
	f.requests = append(f.requests, aliasRequest{r.Method, r.URL.Path, r.URL.RawQuery, body})
	f.Unlock()

	switch {
	case r.URL.Path == "/api/v1/assets/assets/" && r.Method == http.MethodGet:
		_, _ = w.Write([]byte(`{"count":1,"results":[{"id":"A1","name":"node-071","address":"192.0.2.71","platform":{"id":"P1","name":"Linux"},"protocols":[{"name":"ssh","port":22}],"is_active":true}]}`))
	case r.URL.Path == "/api/v1/assets/assets/A1/" && r.Method == http.MethodGet:
		f.Lock()
		hasAccount := f.hasAccount
		f.Unlock()
		if hasAccount {
			_, _ = w.Write([]byte(`{"id":"A1","name":"node-071","address":"192.0.2.71","platform":{"id":"P1","name":"Linux"},"protocols":[{"name":"ssh","port":22}],"is_active":true,"accounts":[{"id":"AC1","username":"opsuser","name":"opsuser","is_active":true}]}`))
		} else {
			_, _ = w.Write([]byte(`{"id":"A1","name":"node-071","address":"192.0.2.71","platform":{"id":"P1","name":"Linux"},"protocols":[{"name":"ssh","port":22}],"is_active":true,"accounts":[]}`))
		}
	case r.URL.Path == "/api/v1/accounts/accounts/" && r.Method == http.MethodGet:
		_, _ = w.Write([]byte(`{"count":0,"results":[]}`))
	case r.URL.Path == "/api/v1/accounts/accounts/" && r.Method == http.MethodPost:
		_, _ = w.Write([]byte(`{"id":"AC1","username":"opsuser","name":"opsuser"}`))
	case r.URL.Path == "/api/v1/accounts/accounts/AC1/" && (r.Method == http.MethodGet || r.Method == http.MethodPatch):
		_, _ = w.Write([]byte(`{"id":"AC1","username":"opsuser","name":"opsuser","secret_type":{"value":"password","label":"Password"},"is_active":true,"asset":{"name":"node-071","address":"192.0.2.71"}}`))
	case r.URL.Path == "/api/v1/terminal/commands/" && r.Method == http.MethodGet:
		_, _ = w.Write([]byte(`{"count":0,"results":[]}`))
	default:
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"detail":"unexpected request"}`))
	}
}

func aliasTestSession(t *testing.T, h http.Handler) *mcp.ClientSession {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	c := repository.NewBase(srv.URL, "test-token", srv.Client())
	return testsupport.NewSession(t, "jms-alias-test", reg.Options{Policy: policy.Table}, func(r *reg.Registry) {
		RegisterStatusTools(r, c)
		RegisterTranscriptTools(r, c)
		RegisterAccountWriteTools(r, c)
		RegisterAssetWriteTools(r, c)
	})
}

func callAliasTool(t *testing.T, cs *mcp.ClientSession, tool string, args map[string]any) (*mcp.CallToolResult, string) {
	t.Helper()
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: tool, Arguments: args})
	if err != nil {
		t.Fatalf("call %s: %v", tool, err)
	}
	return res, testsupport.ToolText(t, res)
}

func TestAssetGetAcceptsAssetAndRef(t *testing.T) {
	fake := &aliasFake{}
	cs := aliasTestSession(t, fake)

	for _, args := range []map[string]any{
		{"asset": "node-071"},
		{"ref": "node-071"},
		{"asset": "node-071", "ref": "node-071"},
	} {
		res, txt := callAliasTool(t, cs, "jms_asset_get", args)
		if res.IsError {
			t.Fatalf("jms_asset_get(%v) failed: %s", args, txt)
		}
	}
	for _, args := range []map[string]any{
		{},
		{"asset": "node-071", "ref": "other-asset"},
	} {
		before := len(fake.snapshot())
		res, txt := callAliasTool(t, cs, "jms_asset_get", args)
		if !res.IsError {
			t.Fatalf("jms_asset_get(%v) should fail, got %s", args, txt)
		}
		if len(fake.snapshot()) != before {
			t.Fatalf("jms_asset_get(%v) touched the bastion on invalid input", args)
		}
	}
}

func TestCommandAuditAcceptsSessionIDAndSession(t *testing.T) {
	fake := &aliasFake{}
	cs := aliasTestSession(t, fake)

	for _, args := range []map[string]any{
		{"session_id": "S1"},
		{"session": "S1"},
		{"session_id": "S1", "session": "S1"},
	} {
		before := len(fake.snapshot())
		res, txt := callAliasTool(t, cs, "jms_command_audit", args)
		if res.IsError {
			t.Fatalf("jms_command_audit(%v) failed: %s", args, txt)
		}
		reqs := fake.snapshot()[before:]
		if len(reqs) == 0 || !strings.Contains(reqs[0].query, "session=S1") {
			t.Fatalf("jms_command_audit(%v) did not send session=S1 upstream: %+v", args, reqs)
		}
	}
	before := len(fake.snapshot())
	res, txt := callAliasTool(t, cs, "jms_command_audit", map[string]any{"session_id": "S1", "session": "S2"})
	if !res.IsError {
		t.Fatalf("conflicting session ids should fail, got %s", txt)
	}
	if len(fake.snapshot()) != before {
		t.Fatal("conflicting session ids reached the bastion")
	}
}

func TestAccountCreateSecretPasswordAlias(t *testing.T) {
	fake := &aliasFake{}
	cs := aliasTestSession(t, fake)

	for _, args := range []map[string]any{
		{"asset": "node-071", "account": "opsuser", "secret": "Pw-123456", "confirm": true},
		{"asset": "node-071", "account": "opsuser", "password": "Pw-123456", "confirm": true},
		{"asset": "node-071", "account": "opsuser", "secret": "Pw-123456", "password": "Pw-123456", "confirm": true},
	} {
		before := len(fake.snapshot())
		res, txt := callAliasTool(t, cs, "jms_account_create", args)
		if res.IsError {
			t.Fatalf("jms_account_create(%v) failed: %s", args, txt)
		}
		var posted []aliasRequest
		for _, rq := range fake.snapshot()[before:] {
			if rq.method == http.MethodPost && rq.path == "/api/v1/accounts/accounts/" {
				posted = append(posted, rq)
			}
		}
		if len(posted) != 1 || posted[0].body["secret"] != "Pw-123456" {
			t.Fatalf("jms_account_create(%v) POST secret = %+v", args, posted)
		}
	}

	for _, args := range []map[string]any{
		{"asset": "node-071", "account": "opsuser", "secret": "A", "password": "B", "confirm": true},
		{"asset": "node-071", "account": "opsuser", "password": "Pw-123456", "secret_type": "ssh_key", "confirm": true},
	} {
		before := len(fake.snapshot())
		res, txt := callAliasTool(t, cs, "jms_account_create", args)
		if !res.IsError {
			t.Fatalf("jms_account_create(%v) should fail, got %s", args, txt)
		}
		for _, rq := range fake.snapshot()[before:] {
			if rq.method == http.MethodPost {
				t.Fatalf("jms_account_create(%v) wrote to the bastion on invalid input", args)
			}
		}
	}
}

func TestAccountUpdateSecretPasswordAlias(t *testing.T) {
	fake := &aliasFake{hasAccount: true}
	cs := aliasTestSession(t, fake)

	for _, args := range []map[string]any{
		{"asset": "node-071", "account": "opsuser", "secret": "Pw-654321", "confirm": true},
		{"asset": "node-071", "account": "opsuser", "password": "Pw-654321", "confirm": true},
		{"asset": "node-071", "account": "opsuser", "secret": "Pw-654321", "password": "Pw-654321", "confirm": true},
	} {
		before := len(fake.snapshot())
		res, txt := callAliasTool(t, cs, "jms_account_update", args)
		if res.IsError {
			t.Fatalf("jms_account_update(%v) failed: %s", args, txt)
		}
		var patched []aliasRequest
		for _, rq := range fake.snapshot()[before:] {
			if rq.method == http.MethodPatch && rq.path == "/api/v1/accounts/accounts/AC1/" {
				patched = append(patched, rq)
			}
		}
		if len(patched) != 1 || patched[0].body["secret"] != "Pw-654321" {
			t.Fatalf("jms_account_update(%v) PATCH secret = %+v", args, patched)
		}
	}

	before := len(fake.snapshot())
	res, txt := callAliasTool(t, cs, "jms_account_update", map[string]any{
		"asset": "node-071", "account": "opsuser", "secret": "A", "password": "B", "confirm": true,
	})
	if !res.IsError {
		t.Fatalf("conflicting secrets should fail, got %s", txt)
	}
	for _, rq := range fake.snapshot()[before:] {
		if rq.method == http.MethodPatch {
			t.Fatal("conflicting secrets reached PATCH")
		}
	}
}
