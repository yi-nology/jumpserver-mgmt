package handler

// The 5.3.0 Agent / MCP tools and the release-gated filters.
//
// These tests use a fake bastion whose public settings endpoint reports a
// chosen release. That is the same signal the real probe reads, so the tests
// exercise the real capability path (not a config override): on v5.2.1 the
// 5.3-only tools must refuse with the shared wording before touching their
// endpoints; on v5.3.0 they read the fake audit data; a 403 from an audit
// endpoint must be an error, not an empty list.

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

type agentFakeState struct {
	mu             sync.Mutex
	version        string
	forbidActions  bool
	forbidOverview bool
	emptyAssets    bool
	missingCredRow bool
	auditHits      int
	clientHits     int
	overviewHits   int
	credHits       int
	ftpHits        int
	sessionCats    []string
	ftpCats        []string
}

func (s *agentFakeState) recordCat(dst *[]string, v string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	*dst = append(*dst, v)
}

func agentFakeBastion(t *testing.T, state *agentFakeState) http.Handler {
	t.Helper()
	jsonOK := func(w http.ResponseWriter, v any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/settings/public/open/":
			jsonOK(w, map[string]any{"INTERFACE": map[string]any{"version": state.version}})
		case "/api/v1/users/profile/":
			jsonOK(w, map[string]any{
				"id": "u-admin", "username": "admin", "name": "Administrator", "is_superuser": true,
			})
		case "/api/v1/assets/assets/":
			if state.emptyAssets {
				jsonOK(w, map[string]any{"count": 0, "results": []map[string]any{}})
				return
			}
			jsonOK(w, map[string]any{"count": 1, "results": []map[string]any{
				{"id": "A1", "name": "web-01", "address": "10.0.0.1", "platform": map[string]any{"name": "Linux"}},
			}})
		case "/api/v1/terminal/agent/audit/sessions/":
			state.mu.Lock()
			state.auditHits++
			state.mu.Unlock()
			jsonOK(w, map[string]any{"count": 2, "results": []map[string]any{
				{
					"id": "s1", "user_id": "u1", "user_display": "Alice(alice)", "org_id": "o1",
					"client_id": "cli-1", "asset_id": "A1", "asset_name": "web-01", "asset_address": "10.0.0.1",
					"account": "opsuser", "account_name": "ops", "protocol": "ssh",
					"status": "ready", "status_display": "Ready", "terminal_session_id": "TS1",
					"date_created": "2026/12/20 10:00:00 +0800", "date_expires": "2026/12/27 10:00:00 +0800",
				},
				{
					"id": "s2", "user_id": "u2", "user_display": "Bob(bob)", "org_id": "o2",
					"client_id": "cli-2", "asset_id": "A2", "asset_name": "db-01", "asset_address": "10.0.0.2",
					"account": "dba", "account_name": "db", "protocol": "mysql",
					"status": "closed", "status_display": "Closed",
					"date_created": "2026/12/21 10:00:00 +0800", "date_expires": "2026/12/28 10:00:00 +0800",
				},
			}})
		case "/api/v1/terminal/agent/audit/actions/":
			state.mu.Lock()
			state.auditHits++
			forbid := state.forbidActions
			state.mu.Unlock()
			if forbid {
				w.WriteHeader(http.StatusForbidden)
				jsonOK(w, map[string]any{"detail": "permission denied"})
				return
			}
			jsonOK(w, map[string]any{"count": 2, "results": []map[string]any{
				{
					"id": "a1", "session_id": "s1", "user_id": "u1", "user_display": "Alice(alice)", "org_id": "o1",
					"client_id": "cli-1", "asset_id": "A1", "asset_name": "web-01", "asset_address": "10.0.0.1",
					"account": "opsuser", "account_name": "ops", "protocol": "ssh",
					"kind": "execute_command", "kind_display": "Execute command",
					"status": "succeeded", "status_display": "Succeeded", "request_hash": "h1",
					"result":              map[string]any{"exit_code": 0, "output": "ok"},
					"cancel_requested":    false,
					"date_created":        "2026/12/20 10:00:01 +0800",
					"date_started":        "2026/12/20 10:00:02 +0800",
					"date_finished":       "2026/12/20 10:00:03 +0800",
					"result_expires_at":   "2026/12/20 10:15:03 +0800",
					"terminal_session_id": "TS1",
				},
				{
					"id": "a2", "session_id": "s2", "user_id": "u2", "user_display": "Bob(bob)", "org_id": "o1",
					"client_id": "cli-2", "asset_id": "A2", "asset_name": "db-01", "asset_address": "10.0.0.2",
					"account": "dba", "account_name": "db", "protocol": "mysql",
					"kind": "file_read", "kind_display": "Read file",
					"status": "failed", "status_display": "Failed", "request_hash": "h2",
					"result": map[string]any{"error": "no such file"}, "cancel_requested": false,
					"date_created": "2026/12/21 10:00:01 +0800",
				},
			}})
		case "/api/v1/authentication/user-agent-clients/":
			state.mu.Lock()
			state.clientHits++
			state.mu.Unlock()
			jsonOK(w, map[string]any{"count": 2, "results": []map[string]any{
				{"id": "c1", "name": "Claude Code", "client_id": "cli-1", "status": "active", "expires_at": "2026-12-27T10:00:00Z"},
				{"id": "c2", "name": "Old Agent", "client_id": "cli-2", "status": "expired", "expires_at": "2026-12-01T10:00:00Z"},
			}})
		case "/api/v1/authentication/security-overview/":
			state.mu.Lock()
			state.overviewHits++
			forbid := state.forbidOverview
			state.mu.Unlock()
			if forbid {
				w.WriteHeader(http.StatusForbidden)
				jsonOK(w, map[string]any{"detail": "permission denied"})
				return
			}
			jsonOK(w, map[string]any{
				"generated_at":      "2026-12-20T10:00:00Z",
				"login_sessions":    map[string]any{"count": 3, "current": 1, "other": 2},
				"asset_sessions":    map[string]any{"count": 2},
				"access_keys":       map[string]any{"count": 2, "unused_count": 1, "unused_days": 90},
				"temp_tokens":       map[string]any{"count": 0, "next_expiry": nil, "enabled": true},
				"connection_tokens": map[string]any{"count": 1},
				"ssh_keys":          map[string]any{"count": 1},
				"passkeys":          map[string]any{"count": 0, "enabled": false},
				"access_tokens":     map[string]any{"count": 1},
				"mfa":               map[string]any{"enabled": true, "configured": true},
			})
		case "/api/v1/audits/user-credentials/":
			state.mu.Lock()
			state.credHits++
			state.mu.Unlock()
			rows := []map[string]any{
				{"id": "u1", "name": "Alice", "username": "alice", "is_active": true,
					"ssh_keys":    map[string]any{"enabled": 2, "total": 3},
					"access_keys": map[string]any{"enabled": 1, "total": 1},
					"passkeys":    map[string]any{"enabled": 0, "total": 0}, "private_token": true},
				{"id": "u2", "name": "Bob", "username": "bob", "is_active": false,
					"ssh_keys":    map[string]any{"enabled": 0, "total": 1},
					"access_keys": map[string]any{"enabled": 0, "total": 0},
					"passkeys":    map[string]any{"enabled": 1, "total": 1}, "private_token": false},
				{"id": "u3", "name": "Carol", "username": "carol", "is_active": true,
					"ssh_keys":    map[string]any{"enabled": 1, "total": 1},
					"access_keys": map[string]any{"enabled": 0, "total": 0},
					"passkeys":    map[string]any{"enabled": 0, "total": 0}, "private_token": false},
			}
			if state.missingCredRow {
				// A row without is_active / private_token: neither filter can
				// be answered from it, so both must exclude it.
				rows = append(rows, map[string]any{"id": "u4", "name": "Dave", "username": "dave"})
			}
			jsonOK(w, map[string]any{"count": len(rows), "results": rows})
		case "/api/v1/terminal/sessions/":
			state.recordCat(&state.sessionCats, r.URL.Query().Get("category"))
			jsonOK(w, []map[string]any{
				{"id": "ts-ag", "user": "Alice(alice)", "asset": "web-01(10.0.0.1)", "asset_id": "A1",
					"account": "opsuser", "protocol": "ssh", "login_from": map[string]any{"value": "AG", "label": "Agent"},
					"date_start": "2026/12/20 10:00:00 +0800", "has_replay": false, "command_amount": 0},
				{"id": "ts-ah", "user": "Alice(alice)", "asset": "web-01(10.0.0.1)", "asset_id": "A1",
					"account": "opsuser", "protocol": "ssh", "login_from": map[string]any{"value": "AH", "label": "Agent initiated"},
					"date_start": "2026/12/21 10:00:00 +0800", "has_replay": false, "command_amount": 0},
				{"id": "ts-wt", "user": "Bob(bob)", "asset": "db-01(10.0.0.2)", "asset_id": "A2",
					"account": "dba", "protocol": "mysql", "login_from": map[string]any{"value": "WT", "label": "Web Terminal"},
					"date_start": "2026/12/22 10:00:00 +0800", "has_replay": false, "command_amount": 0},
			})
		case "/api/v1/audits/ftp-logs/":
			state.mu.Lock()
			state.ftpHits++
			state.mu.Unlock()
			state.recordCat(&state.ftpCats, r.URL.Query().Get("category"))
			jsonOK(w, []map[string]any{
				{"id": "f1", "user": "Alice(alice)", "asset": "web-01(10.0.0.1)", "account": "opsuser",
					"operate": map[string]any{"value": "upload", "label": "Upload"}, "filename": "/tmp/a",
					"date_start": "2026/12/20 10:00:00 +0800", "is_success": true, "session": "ts-ag"},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
			jsonOK(w, map[string]any{"detail": "no such endpoint: " + r.Method + " " + r.URL.Path})
		}
	})
}

func agentSession(t *testing.T, state *agentFakeState) *mcp.ClientSession {
	t.Helper()
	ts := httptest.NewServer(agentFakeBastion(t, state))
	t.Cleanup(ts.Close)
	c := repository.NewBase(ts.URL, "test-token", ts.Client())
	return testsupport.NewSession(t, "jms-agent-test", reg.Options{Policy: policy.Table},
		func(r *reg.Registry) {
			RegisterAgentTools(r, c)
			RegisterAuditTools(r, c)
			RegisterTransferTools(r, c)
			RegisterStatusTools(r, c)
		})
}

func callExpectError(t *testing.T, cs *mcp.ClientSession, tool string, args map[string]any) string {
	t.Helper()
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: tool, Arguments: args})
	if err != nil {
		t.Fatalf("call %s: %v", tool, err)
	}
	if !res.IsError {
		t.Fatalf("%s succeeded without the capability; expected a refusal", tool)
	}
	return testsupport.ToolText(t, res)
}

func TestAgentToolsRefuseBefore53WithoutTouchingTheirEndpoints(t *testing.T) {
	state := &agentFakeState{version: "v5.2.1-ce"}
	cs := agentSession(t, state)

	sessionsMsg := callExpectError(t, cs, "jms_agent_sessions", map[string]any{})
	if !strings.Contains(sessionsMsg, "Agent / MCP audit API") || !strings.Contains(sessionsMsg, "5.3.0") {
		t.Errorf("jms_agent_sessions refusal = %q, want the shared capability wording naming 5.3.0", sessionsMsg)
	}
	actionsMsg := callExpectError(t, cs, "jms_agent_actions", map[string]any{})
	if !strings.Contains(actionsMsg, "Agent / MCP audit API") {
		t.Errorf("jms_agent_actions refusal = %q, want the shared capability wording", actionsMsg)
	}
	clientsMsg := callExpectError(t, cs, "jms_agent_clients_list", map[string]any{})
	if !strings.Contains(clientsMsg, "personal Agent / MCP client inventory") {
		t.Errorf("jms_agent_clients_list refusal = %q, want its own capability wording", clientsMsg)
	}
	sessCatMsg := callExpectError(t, cs, "jms_sessions_list", map[string]any{"category": "agent"})
	if !strings.Contains(sessCatMsg, "agent/user log category filter") {
		t.Errorf("category filter refusal = %q, want the log-category capability wording", sessCatMsg)
	}
	fileCatMsg := callExpectError(t, cs, "jms_file_transfers", map[string]any{"category": "agent"})
	if !strings.Contains(fileCatMsg, "agent/user log category filter") {
		t.Errorf("file category refusal = %q, want the log-category capability wording", fileCatMsg)
	}
	overviewMsg := callExpectError(t, cs, "jms_security_overview", map[string]any{})
	if !strings.Contains(overviewMsg, "personal security credential overview") {
		t.Errorf("jms_security_overview refusal = %q, want its capability wording", overviewMsg)
	}
	credMsg := callExpectError(t, cs, "jms_user_credentials", map[string]any{})
	if !strings.Contains(credMsg, "user credential overview") {
		t.Errorf("jms_user_credentials refusal = %q, want its capability wording", credMsg)
	}

	state.mu.Lock()
	defer state.mu.Unlock()
	if state.auditHits != 0 || state.clientHits != 0 || state.ftpHits != 0 || len(state.sessionCats) != 0 ||
		state.overviewHits != 0 || state.credHits != 0 {
		t.Errorf("refused calls still reached the deployment: audit=%d client=%d overview=%d creds=%d ftp=%d sessionCats=%v",
			state.auditHits, state.clientHits, state.overviewHits, state.credHits, state.ftpHits, state.sessionCats)
	}
}

func TestAgentAuditToolsRead53Data(t *testing.T) {
	state := &agentFakeState{version: "v5.3.0-ce"}
	cs := agentSession(t, state)

	out := testsupport.CallToolJSON(t, cs, "jms_agent_sessions", map[string]any{})
	if out["count"].(float64) != 2 || out["total"].(float64) != 2 {
		t.Fatalf("agent sessions envelope = %v, want count=2 total=2", out)
	}
	items := out["items"].([]any)
	first := items[0].(map[string]any)
	if first["id"] != "s2" {
		t.Errorf("first session = %v, want newest first (s2)", first["id"])
	}
	if first["asset_name"] != "db-01" || first["client_id"] != "cli-2" {
		t.Errorf("first session fields = %v, want db-01/cli-2", first)
	}

	byUser := testsupport.CallToolJSON(t, cs, "jms_agent_sessions", map[string]any{"user": "alice"})
	if byUser["count"].(float64) != 1 || byUser["items"].([]any)[0].(map[string]any)["id"] != "s1" {
		t.Errorf("user filter result = %v, want s1 only", byUser)
	}
	byAsset := testsupport.CallToolJSON(t, cs, "jms_agent_sessions", map[string]any{"asset": "web-01"})
	if byAsset["count"].(float64) != 1 || byAsset["items"].([]any)[0].(map[string]any)["id"] != "s1" {
		t.Errorf("asset filter result = %v, want s1 only", byAsset)
	}
	byStatus := testsupport.CallToolJSON(t, cs, "jms_agent_sessions", map[string]any{"status": "closed"})
	if byStatus["count"].(float64) != 1 || byStatus["items"].([]any)[0].(map[string]any)["id"] != "s2" {
		t.Errorf("status filter result = %v, want s2 only", byStatus)
	}

	actions := testsupport.CallToolJSON(t, cs, "jms_agent_actions", map[string]any{})
	if actions["count"].(float64) != 2 {
		t.Fatalf("agent actions envelope = %v, want 2 rows", actions)
	}
	a1 := testsupport.CallToolJSON(t, cs, "jms_agent_actions", map[string]any{"session_id": "s1"})
	if a1["count"].(float64) != 1 {
		t.Fatalf("session filter = %v, want one action", a1)
	}
	row := a1["items"].([]any)[0].(map[string]any)
	if row["kind"] != "execute_command" || !strings.Contains(row["result"].(string), "exit_code") {
		t.Errorf("action row = %v, want kind execute_command and serialized result", row)
	}
	if row["cancel_requested"] != false {
		t.Errorf("cancel_requested = %v, want false", row["cancel_requested"])
	}
	byKind := testsupport.CallToolJSON(t, cs, "jms_agent_actions", map[string]any{"kind": "file_read"})
	if byKind["count"].(float64) != 1 || byKind["items"].([]any)[0].(map[string]any)["id"] != "a2" {
		t.Errorf("kind filter result = %v, want a2 only", byKind)
	}

	clients := testsupport.CallToolJSON(t, cs, "jms_agent_clients_list", map[string]any{})
	if clients["count"].(float64) != 2 {
		t.Fatalf("agent clients = %v, want 2 rows", clients)
	}
	active := testsupport.CallToolJSON(t, cs, "jms_agent_clients_list", map[string]any{"status": "active"})
	if active["count"].(float64) != 1 || active["items"].([]any)[0].(map[string]any)["client_id"] != "cli-1" {
		t.Errorf("active clients = %v, want cli-1 only", active)
	}
}

// A 403 on one audit endpoint (the token may hold one permission and not
// the other) must be an error, not an empty list.
func TestAgentActionPermissionErrorIsNotAnEmptyList(t *testing.T) {
	state := &agentFakeState{version: "v5.3.0-ce", forbidActions: true}
	cs := agentSession(t, state)
	msg := callExpectError(t, cs, "jms_agent_actions", map[string]any{})
	if strings.TrimSpace(msg) == "" {
		t.Error("a 403 produced an empty error message")
	}
	if !strings.Contains(strings.ToLower(msg), "permission") && !strings.Contains(msg, "403") {
		t.Errorf("403 message = %q, want it to carry the permission/403 refusal", msg)
	}
}

func TestLogCategoryFiltersPassCategoryOn53(t *testing.T) {
	state := &agentFakeState{version: "v5.3.0-ce"}
	cs := agentSession(t, state)

	agentOut := testsupport.CallToolJSON(t, cs, "jms_sessions_list", map[string]any{"category": "agent"})
	if agentOut["count"].(float64) != 1 || agentOut["items"].([]any)[0].(map[string]any)["id"] != "ts-ag" {
		t.Errorf("category=agent sessions = %v, want ts-ag only", agentOut)
	}
	userOut := testsupport.CallToolJSON(t, cs, "jms_sessions_list", map[string]any{"category": "user"})
	if userOut["count"].(float64) != 2 {
		t.Errorf("category=user sessions = %v, want ts-ah and ts-wt (AH counts as user)", userOut)
	}
	ft := testsupport.CallToolJSON(t, cs, "jms_file_transfers", map[string]any{"category": "agent"})
	if ft["count"].(float64) != 1 {
		t.Errorf("category=agent ftp logs = %v, want 1 row", ft)
	}

	state.mu.Lock()
	defer state.mu.Unlock()
	if len(state.sessionCats) < 2 || state.sessionCats[0] != "agent" || state.sessionCats[1] != "user" {
		t.Errorf("session category queries = %v, want [agent user]", state.sessionCats)
	}
	if len(state.ftpCats) != 1 || state.ftpCats[0] != "agent" {
		t.Errorf("ftp category queries = %v, want [agent]", state.ftpCats)
	}
}

func TestStatusReportsTheExactRelease(t *testing.T) {
	state := &agentFakeState{version: "v5.3.0-ce"}
	cs := agentSession(t, state)
	out := testsupport.CallToolJSON(t, cs, "jms_status", map[string]any{})
	if out["version"] != "v5" {
		t.Errorf("version = %v, want v5", out["version"])
	}
	if out["release"] != "v5.3.0-ce" {
		t.Errorf("release = %v, want v5.3.0-ce", out["release"])
	}
	if out["edition"] != "ce" {
		t.Errorf("edition = %v, want ce", out["edition"])
	}
	caps, ok := out["capabilities"].(map[string]any)
	if !ok {
		t.Fatalf("capabilities = %v (%T), want an object", out["capabilities"], out["capabilities"])
	}
	if caps["chat_ai_delegation"] != "present" || caps["agent_mcp_audit"] != "present" ||
		caps["agent_mcp_clients"] != "present" || caps["agent_log_category"] != "present" {
		t.Errorf("capabilities = %v, want all four present on 5.3.0", caps)
	}
}

// The capability map is the three-valued fact: on 5.2.1 the 5.3 features
// are absent, while a bare generation (release unknown) leaves them
// unknown. A status caller can therefore tell "not supported" from
// "could not tell" without calling a 5.3 tool to find out.
func TestStatusCapabilitiesReflectTheRelease(t *testing.T) {
	for _, tc := range []struct {
		version string
		want    map[string]string
	}{
		{"v5.2.1-ce", map[string]string{
			"chat_ai_delegation": "present", "agent_mcp_audit": "absent",
			"agent_mcp_clients": "absent", "agent_log_category": "absent",
		}},
		{"v5", map[string]string{
			"chat_ai_delegation": "present", "agent_mcp_audit": "unknown",
			"agent_mcp_clients": "unknown", "agent_log_category": "unknown",
		}},
	} {
		state := &agentFakeState{version: tc.version}
		cs := agentSession(t, state)
		out := testsupport.CallToolJSON(t, cs, "jms_status", map[string]any{})
		caps, ok := out["capabilities"].(map[string]any)
		if !ok {
			t.Fatalf("%s: capabilities = %v (%T), want an object", tc.version, out["capabilities"], out["capabilities"])
		}
		for k, want := range tc.want {
			if caps[k] != want {
				t.Errorf("%s: capability %s = %v, want %s", tc.version, k, caps[k], want)
			}
		}
	}
}

func TestSecurityOverviewReads53Data(t *testing.T) {
	state := &agentFakeState{version: "v5.3.0-ce"}
	cs := agentSession(t, state)
	out := testsupport.CallToolJSON(t, cs, "jms_security_overview", map[string]any{})
	if out["generated_at"] != "2026-12-20T10:00:00Z" {
		t.Errorf("generated_at = %v, want the API timestamp", out["generated_at"])
	}
	ls := out["login_sessions"].(map[string]any)
	if ls["count"].(float64) != 3 || ls["current"].(float64) != 1 || ls["other"].(float64) != 2 {
		t.Errorf("login_sessions = %v, want 3/1/2", ls)
	}
	ak := out["access_keys"].(map[string]any)
	if ak["unused_count"].(float64) != 1 || ak["unused_days"].(float64) != 90 {
		t.Errorf("access_keys = %v, want unused_count=1 unused_days=90", ak)
	}
	tt := out["temp_tokens"].(map[string]any)
	if tt["enabled"] != true || tt["count"].(float64) != 0 {
		t.Errorf("temp_tokens = %v, want enabled=true count=0", tt)
	}
	mfa := out["mfa"].(map[string]any)
	if mfa["enabled"] != true || mfa["configured"] != true {
		t.Errorf("mfa = %v, want enabled/configured true", mfa)
	}
	if out["ssh_keys"].(map[string]any)["count"].(float64) != 1 {
		t.Errorf("ssh_keys = %v, want count=1", out["ssh_keys"])
	}
}

func TestSecurityOverviewPermissionErrorIsNotZeroData(t *testing.T) {
	state := &agentFakeState{version: "v5.3.0-ce", forbidOverview: true}
	cs := agentSession(t, state)
	msg := callExpectError(t, cs, "jms_security_overview", map[string]any{})
	if strings.TrimSpace(msg) == "" {
		t.Error("a 403 produced an empty error message")
	}
}

func TestUserCredentialsReads53DataAndFilters(t *testing.T) {
	state := &agentFakeState{version: "v5.3.0-ce"}
	cs := agentSession(t, state)
	out := testsupport.CallToolJSON(t, cs, "jms_user_credentials", map[string]any{})
	if out["count"].(float64) != 3 || out["total"].(float64) != 3 {
		t.Fatalf("user credentials envelope = %v, want count=3 total=3", out)
	}
	items := out["items"].([]any)
	if items[0].(map[string]any)["username"] != "alice" || items[2].(map[string]any)["username"] != "carol" {
		t.Errorf("items are not sorted by username: %v", items)
	}
	alice := items[0].(map[string]any)
	if alice["ssh_keys"].(map[string]any)["enabled"].(float64) != 2 || alice["private_token"] != true {
		t.Errorf("alice row = %v, want ssh enabled=2 private_token=true", alice)
	}
	bySearch := testsupport.CallToolJSON(t, cs, "jms_user_credentials", map[string]any{"search": "bob"})
	if bySearch["count"].(float64) != 1 || bySearch["items"].([]any)[0].(map[string]any)["id"] != "u2" {
		t.Errorf("search result = %v, want u2 only", bySearch)
	}
	inactive := testsupport.CallToolJSON(t, cs, "jms_user_credentials", map[string]any{"is_active": false})
	if inactive["count"].(float64) != 1 || inactive["items"].([]any)[0].(map[string]any)["id"] != "u2" {
		t.Errorf("is_active=false result = %v, want u2 only", inactive)
	}
	noSecret := testsupport.CallToolJSON(t, cs, "jms_user_credentials", map[string]any{"tokenless_only": true})
	if noSecret["count"].(float64) != 2 {
		t.Errorf("no_secret result = %v, want bob and carol", noSecret)
	}
}

func TestAgentAuditFiltersOrgSinceAndDeletedAsset(t *testing.T) {
	state := &agentFakeState{version: "v5.3.0-ce"}
	cs := agentSession(t, state)

	byOrg := testsupport.CallToolJSON(t, cs, "jms_agent_sessions", map[string]any{"org_id": "o2"})
	if byOrg["count"].(float64) != 1 || byOrg["items"].([]any)[0].(map[string]any)["id"] != "s2" {
		t.Errorf("org filter result = %v, want s2 only", byOrg)
	}
	bySince := testsupport.CallToolJSON(t, cs, "jms_agent_sessions", map[string]any{"since": "2026-12-21"})
	if bySince["count"].(float64) != 1 || bySince["items"].([]any)[0].(map[string]any)["id"] != "s2" {
		t.Errorf("since filter result = %v, want s2 only", bySince)
	}
	msg := callExpectError(t, cs, "jms_agent_sessions", map[string]any{"since": "nonsense"})
	if !strings.Contains(msg, "cannot read since") {
		t.Errorf("bad since message = %q, want it to say the date could not be read", msg)
	}
	byActionSince := testsupport.CallToolJSON(t, cs, "jms_agent_actions", map[string]any{"since": "2026-12-21"})
	if byActionSince["count"].(float64) != 1 || byActionSince["items"].([]any)[0].(map[string]any)["id"] != "a2" {
		t.Errorf("actions since result = %v, want a2 only", byActionSince)
	}

	// A deleted asset is no longer in /assets/assets/: the filter falls back
	// to the label the audit row carries, and says so in the note.
	deleted := &agentFakeState{version: "v5.3.0-ce", emptyAssets: true}
	cs2 := agentSession(t, deleted)
	sess := testsupport.CallToolJSON(t, cs2, "jms_agent_sessions", map[string]any{"asset": "web-01"})
	if sess["count"].(float64) != 1 || sess["items"].([]any)[0].(map[string]any)["id"] != "s1" {
		t.Errorf("deleted-asset session fallback = %v, want s1 only", sess)
	}
	if note, _ := sess["note"].(string); !strings.Contains(note, "not in the bastion's list") {
		t.Errorf("deleted-asset note = %q, want it to explain the label fallback", note)
	}
	acts := testsupport.CallToolJSON(t, cs2, "jms_agent_actions", map[string]any{"asset": "db-01"})
	if acts["count"].(float64) != 1 || acts["items"].([]any)[0].(map[string]any)["id"] != "a2" {
		t.Errorf("deleted-asset action fallback = %v, want a2 only", acts)
	}
}

func TestUserCredentialsMissingFieldsAreExcludedByFilters(t *testing.T) {
	state := &agentFakeState{version: "v5.3.0-ce", missingCredRow: true}
	cs := agentSession(t, state)
	all := testsupport.CallToolJSON(t, cs, "jms_user_credentials", map[string]any{})
	if all["count"].(float64) != 4 {
		t.Fatalf("unfiltered count = %v, want 4 rows (including the sparse row)", all["count"])
	}
	active := testsupport.CallToolJSON(t, cs, "jms_user_credentials", map[string]any{"is_active": true})
	if active["count"].(float64) != 2 {
		t.Errorf("is_active=true count = %v, want 2 (the sparse row must not pass)", active["count"])
	}
	tokenless := testsupport.CallToolJSON(t, cs, "jms_user_credentials", map[string]any{"tokenless_only": true})
	if tokenless["count"].(float64) != 2 {
		t.Errorf("tokenless_only count = %v, want 2 (the sparse row must not pass)", tokenless["count"])
	}
}
