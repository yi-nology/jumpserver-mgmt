package handler

// query_logic_test.go pins the query/logic defects of the 2026-12 batch
// (#46, #47, #50, #52): they are all "the answer looked fine while the fact
// was wrong" cases -- a deleted asset found by nothing, a group-held
// permission reported as []; a session wait that ignored cancellation.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/yi-nology/jumpserver-kit/pkg/reg"
	"github.com/yi-nology/jumpserver-kit/pkg/testsupport"
	"github.com/yi-nology/jumpserver-mgmt/internal/repository"
	"github.com/yi-nology/jumpserver-mgmt/internal/service/policy"
)

// qlSession drives one registry against a bare handler: no shared fake, so
// every test states exactly which endpoints it answers and how.
func qlSession(t *testing.T, handler http.Handler, register func(*reg.Registry, *repository.Client)) *mcp.ClientSession {
	t.Helper()
	ts := httptest.NewServer(handler)
	t.Cleanup(ts.Close)
	c := repository.NewBase(ts.URL, "test-token", ts.Client())
	return testsupport.NewSession(t, "jms-query-logic-test", reg.Options{Policy: policy.Table},
		func(r *reg.Registry) { register(r, c) })
}

func qlJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func qlNotFound(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(http.StatusNotFound)
	qlJSON(w, map[string]any{"detail": "no such endpoint: " + r.Method + " " + r.URL.Path})
}

// #46: the deleted-asset fallback turned the reference lowercase but never
// looked at the row's asset_id, so a deleted asset could not be found by its
// UUID, and the name comparison was written so that only the reference was
// known to be folded.
func TestDeletedAgentAssetFilterMatchesNameCaseAndID(t *testing.T) {
	f := &agentAssetFilter{ref: "web-prod-01"}
	if !f.match(map[string]any{"asset_id": "A1", "asset_name": "Web-Prod-01", "asset_address": "10.0.0.1"}) {
		t.Error(`#46: a deleted asset named "Web-Prod-01" must match the reference "Web-Prod-01"`)
	}
	const id = "7C4A1C4E-1111-2222-3333-444455556666"
	f2 := &agentAssetFilter{ref: strings.ToLower(id)}
	if !f2.match(map[string]any{"asset_id": id, "asset_name": "Web-Prod-01", "asset_address": "10.0.0.1"}) {
		t.Error("#46: a deleted asset must be found by its id — asset_id was never checked")
	}
	if f2.match(map[string]any{"asset_id": "other", "asset_name": "Web-Prod-02", "asset_address": "10.0.0.2"}) {
		t.Error("#46: an unrelated row matched the id filter")
	}
}

// #46: jms_access_matrix promises "the permissions that give it to them" but
// only read detail["users"]; a permission held through a user group left the
// user's permissions list empty while assets_reachable said otherwise.
func TestAccessMatrixExpandsPermissionsHeldByAUserGroup(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/users/users/":
			qlJSON(w, map[string]any{"count": 1, "results": []map[string]any{
				{"id": "u1", "username": "alice", "name": "Alice", "is_active": true},
			}})
		case "/api/v1/perms/asset-permissions/":
			qlJSON(w, map[string]any{"count": 1, "results": []map[string]any{
				{"id": "p1", "name": "group-perm", "users_amount": 0, "assets_amount": 1, "accounts": []string{"@ALL"}},
			}})
		case "/api/v1/perms/asset-permissions/p1/":
			qlJSON(w, map[string]any{
				"id": "p1", "name": "group-perm", "users": []any{},
				"user_groups": []map[string]any{{"id": "g1", "name": "ops"}},
				"accounts":    []string{"@ALL"}, "assets": []any{}, "nodes": []any{},
			})
		case "/api/v1/users/groups/g1/":
			// The group DETAIL carries its members as bare ids
			// (PrimaryKeyRelatedField) — the shape identity.go records.
			qlJSON(w, map[string]any{"id": "g1", "name": "ops", "users": []string{"u1"}})
		case "/api/v1/perms/users/u1/assets/":
			qlJSON(w, map[string]any{"count": 1, "results": []map[string]any{
				{"id": "a1", "name": "web-01", "address": "10.0.0.1", "platform": map[string]any{"name": "Linux"}},
			}})
		default:
			qlNotFound(w, r)
		}
	})
	cs := qlSession(t, handler, func(r *reg.Registry, c *repository.Client) { RegisterCoverageTools(r, c) })
	out := testsupport.CallToolJSON(t, cs, "jms_access_matrix", map[string]any{})
	items, _ := out["items"].([]any)
	if len(items) != 1 {
		t.Fatalf("#46: matrix = %v, want one user", out)
	}
	u := items[0].(map[string]any)
	perms, _ := u["permissions"].([]any)
	if len(perms) != 1 || perms[0] != "group-perm" {
		t.Errorf("#46: permissions = %v, want [group-perm]: the permission is held through user group g1", u["permissions"])
	}
	if got, _ := u["assets_reachable"].(float64); got != 1 {
		t.Errorf("assets_reachable = %v, want 1", u["assets_reachable"])
	}
}

// #47: the tool schema promised "omit key_id to remove every key of that
// user" while the body refused an empty key_id — the contract and the
// runtime disagreed, so a model following the schema got an error.
func TestSSHKeyRemoveSchemaRequiresAKeyID(t *testing.T) {
	c := repository.NewBase("http://127.0.0.1:1", "t", nil)
	cs := testsupport.NewSession(t, "jms-sshkey-schema-test", reg.Options{Policy: policy.Table},
		func(r *reg.Registry) { RegisterUserTools(r, c) })
	list, err := cs.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatalf("list tools: %v", err)
	}
	found := false
	for _, tool := range list.Tools {
		if tool.Name != "jms_user_sshkey_remove" {
			continue
		}
		found = true
		b, merr := json.Marshal(tool.InputSchema)
		if merr != nil {
			t.Fatalf("marshal input schema: %v", merr)
		}
		var schema struct {
			Required   []string `json:"required"`
			Properties map[string]struct {
				Description string `json:"description"`
			} `json:"properties"`
		}
		if uerr := json.Unmarshal(b, &schema); uerr != nil {
			t.Fatalf("unmarshal input schema: %v", uerr)
		}
		hasRequired := false
		for _, req := range schema.Required {
			if req == "key_id" {
				hasRequired = true
			}
		}
		if !hasRequired {
			t.Errorf("#47: key_id is not in the schema's required list: %v — the runtime refuses an empty key_id", schema.Required)
		}
		desc := schema.Properties["key_id"].Description
		if strings.Contains(desc, "omit to remove every key") {
			t.Errorf("#47: key_id description still promises '%s' while the runtime refuses an empty key_id", desc)
		}
	}
	if !found {
		t.Fatal("jms_user_sshkey_remove is not registered")
	}
}

// #47: when the 201 omitted the owner (or named it as an object), the old
// code skipped both the wrong-owner rollback and the verification, and still
// reported verified=true. The owner now comes from the key list.
func TestSSHKeyAddVerifiesTheOwnerWhenTheResponseOmitsIt(t *testing.T) {
	key := rsaPublicKey(t)
	type sshFake struct {
		mu      sync.Mutex
		keys    []map[string]any
		deletes []string
		listErr bool
	}
	fake := func(f *sshFake) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.URL.Path == "/api/v1/users/users/" && r.Method == http.MethodGet:
				qlJSON(w, map[string]any{"count": 1, "results": []map[string]any{
					{"id": "U-AI", "username": "ai", "name": "ai", "is_active": true},
				}})
			case r.URL.Path == "/api/v1/authentication/ssh-key/" && r.Method == http.MethodPost:
				// The 201 carries no "user" field (the audit's finding).
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusCreated)
				_, _ = w.Write([]byte(`{"id":"K1"}`))
			case r.URL.Path == "/api/v1/authentication/ssh-key/" && r.Method == http.MethodGet:
				f.mu.Lock()
				keys, listErr := f.keys, f.listErr
				f.mu.Unlock()
				if listErr {
					w.WriteHeader(http.StatusInternalServerError)
					qlJSON(w, map[string]any{"detail": "boom"})
					return
				}
				qlJSON(w, map[string]any{"count": len(keys), "results": keys})
			case strings.HasPrefix(r.URL.Path, "/api/v1/authentication/ssh-key/K1/") && r.Method == http.MethodDelete:
				f.mu.Lock()
				f.deletes = append(f.deletes, r.URL.Path)
				f.mu.Unlock()
				w.WriteHeader(http.StatusNoContent)
			default:
				qlNotFound(w, r)
			}
		})
	}
	call := func(f *sshFake) (bool, map[string]any, string) {
		cs := qlSession(t, fake(f), func(r *reg.Registry, c *repository.Client) { RegisterUserTools(r, c) })
		return callRaw(t, cs, "jms_user_sshkey_add", map[string]any{
			"user": "ai", "public_key": key, "confirm": true,
		})
	}

	// The key list names the requested owner: verified is true.
	f1 := &sshFake{keys: []map[string]any{{"id": "K1", "user": map[string]any{"id": "U-AI"}}}}
	isErr, out, txt := call(f1)
	if isErr {
		t.Fatalf("adding a key answered with an error: %s", txt)
	}
	if v, _ := out["verified"].(bool); !v {
		t.Errorf("#47: verified = %v, want true: the key list shows K1 on the requested user", out["verified"])
	}
	if out["owner_user_id"] != "U-AI" {
		t.Errorf("#47: owner_user_id = %v, want U-AI (read from the key list when the 201 omits it)", out["owner_user_id"])
	}

	// The key is not in the list at all: the owner cannot be verified, and the
	// answer must say so instead of claiming verified=true.
	f2 := &sshFake{keys: []map[string]any{{"id": "K2", "user": "U-AI"}}}
	isErr, out2, txt2 := call(f2)
	if isErr {
		t.Fatalf("an unverifiable owner is a warning, not a failed write: %s", txt2)
	}
	if v, _ := out2["verified"].(bool); v {
		t.Errorf("#47: verified = true although the 201 named no owner and K1 is not in the key list: %s", txt2)
	}
	if hint, _ := out2["hint"].(string); !strings.Contains(hint, "could not be verified") {
		t.Errorf("#47: hint = %q, want it to say the owner could not be verified", hint)
	}

	// The key list could not be read: same answer — not verified.
	f3 := &sshFake{listErr: true}
	isErr, out3, txt3 := call(f3)
	if isErr {
		t.Fatalf("a failed key-list read must not fail the add: %s", txt3)
	}
	if v, _ := out3["verified"].(bool); v {
		t.Errorf("#47: verified = true although the owner could not be checked: %s", txt3)
	}

	// The key list shows ANOTHER owner: this is the wrong-account case the
	// empty owner used to skip — the key is removed again and the call fails.
	f4 := &sshFake{keys: []map[string]any{{"id": "K1", "user": "U-OTHER"}}}
	isErr, _, txt4 := call(f4)
	if !isErr {
		t.Fatalf("#47: a key that landed on U-OTHER answered as a success: %s", txt4)
	}
	if !strings.Contains(txt4, "U-OTHER") {
		t.Errorf("#47: refusal = %q, want it to name the owner the key actually landed on", txt4)
	}
	f4.mu.Lock()
	deletes := append([]string{}, f4.deletes...)
	f4.mu.Unlock()
	if len(deletes) != 1 || !strings.Contains(deletes[0], "/K1/") {
		t.Errorf("#47: rollback DELETE = %v, want the stray key K1 removed again", deletes)
	}
}

// connFake serves jms_connectivity_check. flip makes the UNRELATED asset's
// connectivity change on every poll: the old loop collected every asset's
// state, so any flip kept it from settling until the full budget was burnt.
type connFake struct {
	mu     sync.Mutex
	polls  []time.Time
	flip   bool
	others int
}

func (f *connFake) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/api/v1/assets/assets/" && r.Method == http.MethodGet:
			f.mu.Lock()
			f.polls = append(f.polls, time.Now())
			other := "err"
			if f.flip {
				f.others++
				if f.others%2 == 0 {
					other = "ok"
				}
			}
			f.mu.Unlock()
			qlJSON(w, map[string]any{"count": 2, "results": []map[string]any{
				{"id": "A1", "name": "box1", "address": "10.0.0.1", "platform": map[string]any{"name": "Linux"},
					"connectivity": map[string]any{"value": "ok", "label": "OK"}},
				{"id": "A2", "name": "other", "address": "10.0.0.2", "platform": map[string]any{"name": "Linux"},
					"connectivity": map[string]any{"value": other, "label": other}},
			}})
		case strings.HasSuffix(r.URL.Path, "/tasks/") && r.Method == http.MethodPost:
			qlJSON(w, map[string]any{"ok": true})
		default:
			qlNotFound(w, r)
		}
	})
}

// #50: the wait loop slept a fixed 5s step per iteration, so wait=1 slept a
// full 5 seconds -- past the budget the caller asked for.
func TestConnectivityCheckStopsAtItsWaitBudget(t *testing.T) {
	f := &connFake{}
	cs := qlSession(t, f.handler(), func(r *reg.Registry, c *repository.Client) { RegisterOpsTools(r, c) })
	start := time.Now()
	out := testsupport.CallToolJSON(t, cs, "jms_connectivity_check",
		map[string]any{"assets": []string{"box1"}, "wait": 1})
	elapsed := time.Since(start)
	if elapsed > 3*time.Second {
		t.Errorf("#50: wait=1 took %v: the loop slept a full 5s poll past the budget", elapsed)
	}
	if got, _ := out["waited_seconds"].(float64); got > 2 {
		t.Errorf("waited_seconds = %v, want the time actually waited (about 1s)", out["waited_seconds"])
	}
}

// jobFake serves jms_job_run: the job starts and never finishes, so the wait
// loop polls until its budget or cancellation ends it.
type jobFake struct {
	mu    sync.Mutex
	polls []time.Time
}

func (f *jobFake) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/api/v1/assets/assets/" && r.Method == http.MethodGet:
			qlJSON(w, map[string]any{"count": 1, "results": []map[string]any{
				{"id": "A1", "name": "box1", "address": "10.0.0.1", "platform": map[string]any{"name": "Linux"}},
			}})
		case r.URL.Path == "/api/v1/ops/jobs/" && r.Method == http.MethodPost:
			qlJSON(w, map[string]any{"id": "J1", "task_id": "T1"})
		case r.URL.Path == "/api/v1/ops/job-executions/T1/" && r.Method == http.MethodGet:
			f.mu.Lock()
			f.polls = append(f.polls, time.Now())
			f.mu.Unlock()
			qlJSON(w, map[string]any{"id": "T1", "is_finished": false, "is_success": false, "time_cost": "0.1"})
		default:
			qlNotFound(w, r)
		}
	})
}

// #50: the job wait loop slept a fixed 3s step per iteration, so wait=1
// slept a full 3 seconds -- past the budget the caller asked for.
func TestJobRunWaitStopsAtItsBudget(t *testing.T) {
	f := &jobFake{}
	cs := qlSession(t, f.handler(), func(r *reg.Registry, c *repository.Client) { RegisterJobTools(r, c) })
	start := time.Now()
	out := testsupport.CallToolJSON(t, cs, "jms_job_run", map[string]any{
		"assets": []string{"box1"}, "command": "echo x", "wait": 1, "confirm": true,
	})
	if elapsed := time.Since(start); elapsed > 2500*time.Millisecond {
		t.Errorf("#50: wait=1 took %v: the loop slept a full 3s poll past the budget", elapsed)
	}
	if note, _ := out["note"].(string); !strings.Contains(note, "still running") {
		t.Errorf("note = %q, want the job reported as still running", note)
	}
}

// #52: jms_gathered_accounts forwarded the schema's words (pending/confirm)
// as the server's status parameter (which expects 0/1) and filtered nothing
// locally, so status=pending answered every row.
func TestGatheredAccountsFiltersStatusLocally(t *testing.T) {
	f := &truthFake{rows: []gatherRow{
		{id: "P-1", username: "pendinguser", assetID: "TARGET", confirmed: false},
		{id: "C-1", username: "confirmeduser", assetID: "TARGET", confirmed: true},
	}}
	cs := truthSession(t, f)
	isErr, out, txt := callRaw(t, cs, "jms_gathered_accounts", map[string]any{"status": "pending"})
	if isErr {
		t.Fatalf("status=pending failed: %s", txt)
	}
	items, _ := out["items"].([]any)
	if len(items) != 1 || fmt.Sprint(items[0].(map[string]any)["id"]) != "P-1" {
		t.Errorf("#52: status=pending answered %v, want only P-1 (the server parameter expects 0/1, so the filter has to be verified locally): %s",
			out["items"], txt)
	}
	isErr, out2, txt2 := callRaw(t, cs, "jms_gathered_accounts", map[string]any{"status": "confirm"})
	if isErr {
		t.Fatalf("status=confirm failed: %s", txt2)
	}
	items2, _ := out2["items"].([]any)
	if len(items2) != 1 || fmt.Sprint(items2[0].(map[string]any)["id"]) != "C-1" {
		t.Errorf("#52: status=confirm answered %v, want only C-1: %s", out2["items"], txt2)
	}
	isErr, _, txt3 := callRaw(t, cs, "jms_gathered_accounts", map[string]any{"status": "bogus"})
	if !isErr {
		t.Errorf("#52: status=bogus answered normally (%s), want a refusal naming the known states", txt3)
	}
}

// #52: a group's LIST row carries users: null on the deployments in the
// field; jms_user_groups_list read only that row, so every group answered
// with no members.
func TestUserGroupsListFetchesTheGroupDetailForMembers(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/users/groups/":
			qlJSON(w, map[string]any{"count": 1, "results": []map[string]any{
				{"id": "g1", "name": "ops", "users": nil},
			}})
		case "/api/v1/users/groups/g1/":
			qlJSON(w, map[string]any{"id": "g1", "name": "ops", "users": []string{"U1"}})
		case "/api/v1/users/users/":
			qlJSON(w, map[string]any{"count": 1, "results": []map[string]any{
				{"id": "U1", "username": "alice", "name": "Alice"},
			}})
		case "/api/v1/perms/asset-permissions/":
			qlJSON(w, map[string]any{"count": 0, "results": []map[string]any{}})
		default:
			qlNotFound(w, r)
		}
	})
	cs := qlSession(t, handler, func(r *reg.Registry, c *repository.Client) { RegisterGroupTools(r, c) })
	out := testsupport.CallToolJSON(t, cs, "jms_user_groups_list", map[string]any{})
	items, _ := out["items"].([]any)
	if len(items) != 1 {
		t.Fatalf("#52: groups = %v, want one group", out)
	}
	g := items[0].(map[string]any)
	members, _ := g["members"].([]any)
	if len(members) != 1 || members[0] != "Alice" {
		t.Errorf("#52: members = %v, want [Alice] read from the group DETAIL (the list row carries users: null)", g["members"])
	}
	if got, _ := g["members_amount"].(float64); got != 1 {
		t.Errorf("#52: members_amount = %v, want 1", g["members_amount"])
	}
}

// #52: jms_asset_get type-asserted meta[0]["id"].(string); a record without
// a string id panicked the handler instead of answering an error.
func TestAssetGetRefusesARecordWithoutAnID(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/assets/assets/" {
			qlJSON(w, map[string]any{"count": 1, "results": []map[string]any{
				{"name": "weird-box", "address": "10.0.0.9"},
			}})
			return
		}
		qlNotFound(w, r)
	})
	cs := qlSession(t, handler, func(r *reg.Registry, c *repository.Client) { RegisterStatusTools(r, c) })
	isErr, _, txt := callRaw(t, cs, "jms_asset_get", map[string]any{"asset": "weird-box"})
	if !isErr {
		t.Fatalf("#52: an asset record without an id answered normally: %s", txt)
	}
	if !strings.Contains(strings.ToLower(txt), "id") {
		t.Errorf("refusal = %q, want it to say the record carries no id", txt)
	}
}
