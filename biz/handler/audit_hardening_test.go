package handler

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/yi-nology/jumpserver-kit/pkg/reg"
	"github.com/yi-nology/jumpserver-kit/pkg/testsupport"
	"github.com/yi-nology/jumpserver-mgmt/internal/repository"
	"github.com/yi-nology/jumpserver-mgmt/internal/service/policy"
)

// hardeningBastion answers by exact path from routes; a nil value means the
// endpoint fails with 500. Replay downloads are recorded (and served raw when
// the route holds []byte); non-GET request bodies are captured per path.
type hardeningBastion struct {
	url     string
	mu      sync.Mutex
	routes  map[string]any
	replays []string
	bodies  map[string]map[string]any
}

func (b *hardeningBastion) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if strings.HasSuffix(r.URL.Path, "/replay/download/") {
		b.mu.Lock()
		b.replays = append(b.replays, r.URL.Path)
		b.mu.Unlock()
	}
	if r.Body != nil && r.Method != http.MethodGet {
		var captured map[string]any
		if json.NewDecoder(r.Body).Decode(&captured) == nil {
			b.mu.Lock()
			if b.bodies == nil {
				b.bodies = map[string]map[string]any{}
			}
			b.bodies[r.URL.Path] = captured
			b.mu.Unlock()
		}
	}
	v, ok := b.routes[r.URL.Path]
	if !ok {
		http.NotFound(w, r)
		return
	}
	if v == nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	if raw, ok := v.([]byte); ok {
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(raw)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func newHardeningBastion(t *testing.T, routes map[string]any) *hardeningBastion {
	t.Helper()
	b := &hardeningBastion{routes: routes}
	srv := httptest.NewServer(b)
	t.Cleanup(srv.Close)
	b.url = srv.URL
	return b
}

func hardeningSession(t *testing.T, b *hardeningBastion, register func(*reg.Registry, *repository.Client)) *mcp.ClientSession {
	t.Helper()
	c := repository.NewBase(b.url, "test-token", nil)
	return testsupport.NewSession(t, "hardening-test", reg.Options{Policy: policy.Table},
		func(r *reg.Registry) { register(r, c) })
}

// replayArchive builds a legacy replay tar holding one asciicast member whose
// output is the given text.
func replayArchive(t *testing.T, sessionID, output string) []byte {
	t.Helper()
	cast := "{\"version\": 2, \"width\": 80, \"height\": 24}\n" +
		"[0.1, \"o\", " + mustJSON(t, output) + "]\n"
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	if err := tw.WriteHeader(&tar.Header{Name: sessionID + ".cast", Mode: 0o644, Size: int64(len(cast))}); err != nil {
		t.Fatalf("tar header: %v", err)
	}
	if _, err := tw.Write([]byte(cast)); err != nil {
		t.Fatalf("tar write: %v", err)
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("tar close: %v", err)
	}
	return buf.Bytes()
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("json: %v", err)
	}
	return string(b)
}

// #42: the live v5 response carries status {"value": true, "label": "Success"}.
// Comparing the stringified value with "success" marked every good login as a
// failure, and the success argument was not enforced locally either.
func TestLoginLogsReadsTheLiveStatusShape(t *testing.T) {
	b := newHardeningBastion(t, map[string]any{
		"/api/v1/audits/login-logs/": []map[string]any{
			{"username": "alice", "ip": "10.0.0.5", "datetime": "2026/12/27 10:00:00 +0800",
				"status": map[string]any{"value": true, "label": "Success"}},
			{"username": "bob", "ip": "10.0.0.6", "datetime": "2026/12/27 10:01:00 +0800",
				"status": map[string]any{"value": false, "label": "Failed"}},
			{"username": "carol", "ip": "10.0.0.7", "datetime": "2026/12/27 10:02:00 +0800",
				"status": "Failed"},
		},
	})
	cs := hardeningSession(t, b, func(r *reg.Registry, c *repository.Client) { RegisterAuditTools(r, c) })

	out := testsupport.CallToolJSON(t, cs, "jms_login_logs", map[string]any{})
	want := map[string]bool{"alice": true, "bob": false, "carol": false}
	items, _ := out["items"].([]any)
	if len(items) != 3 {
		t.Fatalf("items = %d, want 3: %v", len(items), out)
	}
	for _, it := range items {
		row := it.(map[string]any)
		name, _ := row["username"].(string)
		success, _ := row["success"].(bool)
		if want[name] != success {
			t.Errorf("%s: success = %v, want %v", name, success, want[name])
		}
	}

	failed := testsupport.CallToolJSON(t, cs, "jms_login_logs", map[string]any{"success": false})
	if failed["total"] != float64(2) {
		t.Errorf("success=false total = %v, want 2 (only the two failures): %v", failed["total"], failed)
	}
}

// #44: the bastion answering allowed=false / action=reject is a REFUSAL. The
// tool used to read need_review alone and report "no rule restricts it".
func TestLoginAssetCheckReportsARefusal(t *testing.T) {
	b := newHardeningBastion(t, map[string]any{
		"/api/v1/assets/assets/":          []map[string]any{{"id": "a1", "name": "box1", "address": "10.0.0.1"}},
		"/api/v1/acls/login-acls/":        []any{},
		"/api/v1/acls/login-asset-acls/":  []any{},
		"/api/v1/users/users/":            []map[string]any{{"id": "u1", "username": "alice"}},
		"/api/v1/acls/login-asset/check/": map[string]any{"need_review": false, "allowed": false, "action": "reject", "message": "Denied by ACL"},
	})
	cs := hardeningSession(t, b, func(r *reg.Registry, c *repository.Client) { RegisterSecurityTools(r, c) })

	out := testsupport.CallToolJSON(t, cs, "jms_login_asset_check", map[string]any{"asset": "10.0.0.1", "user": "alice"})
	if out["status"] == "ok" {
		t.Fatalf("a refused login was graded ok: %v", out)
	}
	if verdict, _ := out["verdict"].(string); !strings.Contains(strings.ToUpper(verdict), "REFUS") {
		t.Errorf("verdict does not say the bastion refuses: %q", verdict)
	}
	sc, _ := out["server_check"].(map[string]any)
	if sc == nil || sc["message"] != "Denied by ACL" {
		t.Errorf("the bastion's own message was not carried through: %v", out["server_check"])
	}
}

// #51: a still-running execution (is_finished=false) is not a failure.
func TestJobAuditCountsARunningExecutionAsRunning(t *testing.T) {
	b := newHardeningBastion(t, map[string]any{
		"/api/v1/audits/job-logs/": map[string]any{"count": 3, "results": []map[string]any{
			{"id": "L1", "material": "shell:echo ok", "is_finished": true, "is_success": true,
				"task_id": "T1", "creator_name": "admin", "date_created": "2026/12/27 10:00:01 +0800"},
			{"id": "L2", "material": "shell:echo bad", "is_finished": true, "is_success": false,
				"task_id": "T2", "creator_name": "admin", "date_created": "2026/12/27 10:00:02 +0800"},
			{"id": "L3", "material": "shell:echo slow", "is_finished": false, "is_success": false,
				"task_id": "T3", "creator_name": "admin", "date_created": "2026/12/27 10:00:03 +0800"},
		}},
		"/api/v1/ops/job-executions/": map[string]any{"count": 0, "results": []any{}},
		"/api/v1/audits/jobs/":        map[string]any{"count": 0, "results": []any{}},
	})
	cs := hardeningSession(t, b, func(r *reg.Registry, c *repository.Client) { RegisterJobTools(r, c) })

	out := testsupport.CallToolJSON(t, cs, "jms_job_audit", map[string]any{})
	if out["succeeded"] != float64(1) || out["failed"] != float64(1) {
		t.Errorf("succeeded=%v failed=%v, want 1 and 1 (the running run is not a failure)", out["succeeded"], out["failed"])
	}
	if out["running"] != float64(1) {
		t.Errorf("running = %v, want 1: the unfinished execution must be listed on its own", out["running"])
	}

	only := testsupport.CallToolJSON(t, cs, "jms_job_audit", map[string]any{"only_failed": true})
	failed, _ := only["failed_executions"].([]any)
	if len(failed) != 1 || failed[0].(map[string]any)["id"] != "L2" {
		t.Errorf("failed_executions = %v, want exactly L2 (not the running L3)", failed)
	}
}

// #51: the security review only parsed one timestamp layout and one status
// shape: an RFC 3339 row escaped the time window, and a bare-string "Failed"
// was counted as a success.
func TestSecurityReviewUsesTheTimeWindowAndEveryStatusShape(t *testing.T) {
	recent := time.Now().AddDate(0, 0, -1).Format("2006/01/02 15:04:05 -0700")
	old := time.Now().AddDate(0, 0, -60).Format(time.RFC3339)
	b := newHardeningBastion(t, map[string]any{
		"/api/v1/users/users/": []map[string]any{{
			"id": "u1", "username": "admin", "is_superuser": true, "is_active": true,
			"last_login": recent,
		}},
		"/api/v1/audits/login-logs/": []map[string]any{
			{"username": "ancient", "ip": "203.0.113.9", "datetime": old, "status": "Failed"},
			{"username": "recent", "ip": "203.0.113.10", "datetime": recent, "status": "Failed"},
			{"username": "good", "ip": "203.0.113.11", "datetime": recent,
				"status": map[string]any{"value": true, "label": "Success"}},
		},
		"/api/v1/settings/security/block-ip/": []any{},
	})
	cs := hardeningSession(t, b, func(r *reg.Registry, c *repository.Client) { RegisterSecurityReview(r, c) })

	out := testsupport.CallToolJSON(t, cs, "jms_security_review", map[string]any{"days": 30})
	if out["failed_logins"] != float64(1) {
		t.Fatalf("failed_logins = %v, want 1 (only the recent failure): %v", out["failed_logins"], out)
	}
	byIP, _ := out["failed_by_ip"].(map[string]any)
	if byIP["203.0.113.10"] != float64(1) {
		t.Errorf("failed_by_ip = %v, want the recent failure by 203.0.113.10", byIP)
	}
	if _, leaked := byIP["203.0.113.9"]; leaked {
		t.Errorf("an RFC 3339 row 60 days old escaped the 30-day window: %v", byIP)
	}
}

// #53: since used to be compared as a raw string prefix, so an ISO date
// ("2026-11-01") never matched the "2026/11/05 ..." rows and returned zero.
func TestOperateLogsSinceAcceptsAnISODate(t *testing.T) {
	b := newHardeningBastion(t, map[string]any{
		"/api/v1/audits/operate-logs/": []map[string]any{
			{"datetime": "2026/11/05 10:00:00 +0800", "user": "admin",
				"action":        map[string]any{"value": "update", "label": "Update"},
				"resource_type": "Asset", "resource": "box1", "remote_addr": "10.0.0.1"},
			{"datetime": "2026/10/20 10:00:00 +0800", "user": "admin",
				"action":        map[string]any{"value": "create", "label": "Create"},
				"resource_type": "Asset", "resource": "box2", "remote_addr": "10.0.0.1"},
		},
	})
	cs := hardeningSession(t, b, func(r *reg.Registry, c *repository.Client) { RegisterSecurityTools(r, c) })

	out := testsupport.CallToolJSON(t, cs, "jms_operate_logs", map[string]any{"since": "2026-11-01"})
	if out["total"] != float64(1) {
		t.Fatalf("since=2026-11-01 total = %v, want 1 (the 2026/11/05 row): %v", out["total"], out)
	}

	// An unreadable since must say so, not silently return nothing.
	res, err := cs.CallTool(t.Context(), &mcp.CallToolParams{
		Name: "jms_operate_logs", Arguments: map[string]any{"since": "not-a-date"},
	})
	if err != nil {
		t.Fatalf("call: %v", err)
	}
	if !res.IsError {
		t.Errorf("since=not-a-date was accepted silently: %s", testsupport.ToolText(t, res))
	}
}

// #53: the permission tree is flat with id / title / pId. Mapping title -> pId
// and looking the parent up by TITLE only worked when a node's id equalled its
// title; with numeric ids the path came out as "2/view_account".
func TestRolePermissionPathsFollowParentIDs(t *testing.T) {
	tree := []map[string]any{
		{"id": "1", "title": "$ROOT$", "pId": ""},
		{"id": "2", "title": "accounts.asset", "pId": "1"},
		{"id": "3", "title": "view_account", "pId": "2"},
	}
	b := newHardeningBastion(t, map[string]any{
		"/api/v1/rbac/org-roles/":                         []map[string]any{{"id": "r1", "name": "SomeRole"}},
		"/api/v1/rbac/org-roles/r1/permissions/tree/":     tree,
		"/api/v1/rbac/system-roles/":                      []map[string]any{{"id": "sr1", "name": "SystemAdmin", "display_name": "System Admin", "users_amount": 1}},
		"/api/v1/rbac/system-roles/sr1/permissions/tree/": tree,
	})
	cs := hardeningSession(t, b, func(r *reg.Registry, c *repository.Client) {
		RegisterGatherTools(r, c)
		RegisterLabelRoleTools(r, c)
		RegisterSecurityTools(r, c)
	})

	for _, tc := range []struct {
		tool string
		args map[string]any
	}{
		{"jms_role_permissions", map[string]any{"role": "SomeRole"}},
		{"jms_system_role_permissions", map[string]any{"role": "SystemAdmin"}},
	} {
		out := testsupport.CallToolJSON(t, cs, tc.tool, tc.args)
		paths := []string{}
		items, _ := out["items"].([]any)
		for _, it := range items {
			if p, ok := it.(map[string]any)["path"].(string); ok {
				paths = append(paths, p)
			}
		}
		joined := strings.Join(paths, ",")
		if !strings.Contains(joined, "accounts.asset/view_account") {
			t.Errorf("%s paths = %v, want accounts.asset/view_account among them", tc.tool, paths)
		}
		if strings.Contains(joined, "2/view_account") || strings.Contains(joined, "1/accounts.asset") {
			t.Errorf("%s still splices raw ids into the path: %v", tc.tool, paths)
		}
	}
}

// #53: an attr selector with no match must send "exact", not "".
func TestLoginACLCreateDefaultsAttrMatchToExact(t *testing.T) {
	b := newHardeningBastion(t, map[string]any{
		"/api/v1/acls/login-acls/": map[string]any{"id": "l1", "name": "office-only", "action": "accept"},
	})
	cs := hardeningSession(t, b, func(r *reg.Registry, c *repository.Client) { RegisterLoginACLTools(r, c) })

	testsupport.CallToolJSON(t, cs, "jms_login_acl_create", map[string]any{
		"name":    "office-only",
		"action":  "accept",
		"users":   map[string]any{"type": "attrs", "attrs": []any{map[string]any{"name": "ip", "value": "1.1.1.1"}}},
		"rules":   map[string]any{"ip_group": []any{"*"}},
		"confirm": true,
	})
	b.mu.Lock()
	body := b.bodies["/api/v1/acls/login-acls/"]
	b.mu.Unlock()
	users, _ := body["users"].(map[string]any)
	attrs, _ := users["attrs"].([]any)
	if len(attrs) != 1 {
		t.Fatalf("captured users.attrs = %v, want one attr", users)
	}
	if match, _ := attrs[0].(map[string]any)["match"].(string); match != "exact" {
		t.Errorf("attr match = %q, want exact when omitted", match)
	}
}

// #45: recordings used to be downloaded for EVERY session with a replay —
// including sessions the limit drops and sessions that already have command
// rows. The pulled set must be exactly the sessions kept in the timeline that
// carry no command trail.
func TestAssetEvidencePullsOnlyTheRecordingsItReturns(t *testing.T) {
	cn := "中文输出测试字符串中文输出测试字符串"
	b := newHardeningBastion(t, map[string]any{
		"/api/v1/assets/assets/": []map[string]any{{"id": "a1", "name": "box1", "address": "10.0.0.1"}},
		"/api/v1/terminal/sessions/": []map[string]any{
			{"id": "s1", "asset": "box1(10.0.0.1)", "asset_id": "a1", "user": "u(u)", "account": "ops(ops)",
				"remote_addr": "1.1.1.1", "protocol": "ssh", "date_start": "2026/12/27 22:00:00 +0800",
				"duration": "0:01:00", "has_replay": true, "replay_size": 100,
				"error_reason": map[string]any{"value": "", "label": ""}},
			{"id": "s2", "asset": "box1(10.0.0.1)", "asset_id": "a1", "user": "u(u)", "account": "ops(ops)",
				"remote_addr": "1.1.1.1", "protocol": "ssh", "date_start": "2026/12/26 22:00:00 +0800",
				"duration": "0:01:00", "has_replay": true, "replay_size": 100,
				"error_reason": map[string]any{"value": "", "label": ""}},
		},
		"/api/v1/terminal/commands/": []map[string]any{
			{"id": "c1", "session": "s1", "input": "ls", "output": "ok", "timestamp": 1,
				"timestamp_display": "2026/12/27 22:00:10 +0800"},
		},
		"/api/v1/terminal/sessions/s2/replay/download/": replayArchive(t, "s2", cn),
	})
	cs := hardeningSession(t, b, func(r *reg.Registry, c *repository.Client) { RegisterEvidenceTools(r, c) })

	// limit=1 keeps only s1 (newer, HAS command rows): nothing may be pulled.
	testsupport.CallToolJSON(t, cs, "jms_asset_evidence", map[string]any{
		"asset": "10.0.0.1", "limit": 1, "include_replay": true,
	})
	b.mu.Lock()
	firstPulls := append([]string{}, b.replays...)
	b.mu.Unlock()
	if len(firstPulls) != 0 {
		t.Fatalf("limit=1 pulled %d recording(s) (%v): a session with commands and a dropped session must not be downloaded", len(firstPulls), firstPulls)
	}

	// limit=2: s1 still has commands (no pull); s2 has none and is kept, so it
	// is pulled — and its text is capped on a rune boundary (#49).
	b.mu.Lock()
	b.replays = nil
	b.mu.Unlock()
	out := testsupport.CallToolJSON(t, cs, "jms_asset_evidence", map[string]any{
		"asset": "10.0.0.1", "limit": 2, "include_replay": true, "replay_chars": 10,
	})
	b.mu.Lock()
	pulls := append([]string{}, b.replays...)
	b.mu.Unlock()
	if len(pulls) != 1 || !strings.HasSuffix(pulls[0], "/s2/replay/download/") {
		t.Fatalf("pulls = %v, want exactly s2's recording", pulls)
	}
	for _, it := range out["timeline"].([]any) {
		row := it.(map[string]any)
		if row["session_id"] != "s2" {
			continue
		}
		text, _ := row["replay_text"].(string)
		if text == "" {
			t.Fatalf("s2 carries no replay_text: %v", row)
		}
		if !utf8.ValidString(text) || strings.Contains(text, "\uFFFD") {
			t.Errorf("replay_text is not valid UTF-8 after the cap: %q", text)
		}
	}
}

// #49: transcript and replay text were cut with a byte slice, splitting a
// multi-byte rune and emitting U+FFFD into the answer.
func TestTranscriptAndReplayTruncationKeepUTF8(t *testing.T) {
	cn := "中文输出测试字符串中文输出测试字符串"
	b := newHardeningBastion(t, map[string]any{
		"/api/v1/terminal/commands/": []map[string]any{
			{"id": "c1", "session": "s1", "input": "echo", "output": cn, "timestamp": 1,
				"timestamp_display": "2026/12/27 22:00:10 +0800"},
		},
		"/api/v1/terminal/sessions/s1/":                 map[string]any{"id": "s1", "user": "u", "asset": "box1", "account": "ops", "has_replay": true, "can_replay": true},
		"/api/v1/terminal/sessions/s1/replay/download/": replayArchive(t, "s1", cn),
	})
	cs := hardeningSession(t, b, func(r *reg.Registry, c *repository.Client) { RegisterExtraTools(r, c) })

	// transcript is "echo" (4 bytes) + the Chinese output: 11 bytes lands
	// inside the 3rd Chinese character; replay is the output alone, where 10
	// bytes lands inside the 4th.
	tr := testsupport.CallToolJSON(t, cs, "jms_session_transcript", map[string]any{"session_id": "s1", "max_chars": 11})
	text, _ := tr["transcript"].(string)
	if text == "" {
		t.Fatalf("transcript missing: %v", tr)
	}
	if len(text) > 11 {
		t.Errorf("transcript length = %d bytes, want <= 11", len(text))
	}
	if !utf8.ValidString(text) || strings.Contains(text, "\uFFFD") {
		t.Errorf("transcript was cut mid-rune: %q", text)
	}

	rp := testsupport.CallToolJSON(t, cs, "jms_session_replay", map[string]any{"session_id": "s1", "max_text": 10})
	text, _ = rp["terminal_text"].(string)
	if text == "" {
		t.Fatalf("terminal_text missing: %v", rp)
	}
	if len(text) > 10 {
		t.Errorf("terminal_text length = %d bytes, want <= 10", len(text))
	}
	if !utf8.ValidString(text) || strings.Contains(text, "\uFFFD") {
		t.Errorf("terminal_text was cut mid-rune: %q", text)
	}
}
