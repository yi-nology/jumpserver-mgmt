package handler

// #64: jms_security_review reported need_update_password as
// password_never_rotated. need_update_password means "must change password at
// next login" (an admin reset or policy hit), while "never rotated" is the
// age of date_password_last_updated. The old code named accounts that had
// just rotated and missed stale credentials. The two facts are now separate
// fields and separate checks.

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/yi-nology/jumpserver-kit/pkg/reg"
	"github.com/yi-nology/jumpserver-kit/pkg/testsupport"
	"github.com/yi-nology/jumpserver-mgmt/internal/repository"
)

func secRevUser(id, username, stamp string, needUpdate bool, lastLogin string) map[string]any {
	return map[string]any{
		"id": id, "username": username, "is_superuser": false, "is_active": true,
		"last_login":                 lastLogin,
		"date_password_last_updated": stamp,
		"need_update_password":       needUpdate,
	}
}

func secRevStrings(v any) []string {
	raw, _ := v.([]any)
	out := make([]string, 0, len(raw))
	for _, x := range raw {
		if s, ok := x.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func secRevHas(xs []string, want string) bool {
	for _, x := range xs {
		if x == want {
			return true
		}
	}
	return false
}

func TestSecurityReviewSeparatesPasswordAgeFromForcedChange(t *testing.T) {
	now := time.Now()
	fresh := now.AddDate(0, 0, -2).Format(time.RFC3339)
	stale := now.AddDate(0, 0, -60).Format(time.RFC3339)
	loggedIn := now.AddDate(0, 0, -1).Format(time.RFC3339)

	cases := []struct {
		name            string
		users           []map[string]any
		wantNever       []string
		wantMust        []string
		wantNeverStatus string
		wantMustStatus  string
	}{
		{
			name: "forced change is not reported as never-rotated and stale/empty stamps are",
			users: []map[string]any{
				secRevUser("u1", "alice", fresh, true, loggedIn),  // just rotated, forced change
				secRevUser("u2", "bob", "", false, loggedIn),      // never rotated (no stamp)
				secRevUser("u3", "carol", stale, false, loggedIn), // not rotated within window
				secRevUser("u4", "dave", fresh, false, loggedIn),  // fresh, no flag
			},
			wantNever:       []string{"bob", "carol"},
			wantMust:        []string{"alice"},
			wantNeverStatus: "warn",
			wantMustStatus:  "warn",
		},
		{
			name: "all fresh and no forced change is clean",
			users: []map[string]any{
				secRevUser("u1", "alice", fresh, false, loggedIn),
				secRevUser("u2", "bob", fresh, false, loggedIn),
			},
			wantNever:       []string{},
			wantMust:        []string{},
			wantNeverStatus: "ok",
			wantMustStatus:  "ok",
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/api/v1/users/users/":
					qlJSON(w, map[string]any{"count": len(c.users), "results": c.users})
				case "/api/v1/audits/login-logs/":
					qlJSON(w, map[string]any{"count": 0, "results": []any{}})
				case "/api/v1/settings/security/block-ip/":
					qlJSON(w, []any{})
				default:
					qlNotFound(w, r)
				}
			})
			cs := qlSession(t, handler, func(r *reg.Registry, cl *repository.Client) {
				RegisterSecurityReview(r, cl)
			})
			out := testsupport.CallToolJSON(t, cs, "jms_security_review", map[string]any{"days": 30})

			never := secRevStrings(out["password_never_rotated"])
			if len(never) != len(c.wantNever) {
				t.Errorf("#64: password_never_rotated = %v, want %v", never, c.wantNever)
			}
			for _, w := range c.wantNever {
				if !secRevHas(never, w) {
					t.Errorf("#64: password_never_rotated = %v, want it to contain %q", never, w)
				}
			}
			if secRevHas(never, "alice") && !secRevHas(c.wantNever, "alice") {
				t.Errorf("#64: alice (need_update_password=true, freshly rotated) was reported as password_never_rotated: %v", never)
			}

			must := secRevStrings(out["must_change_password"])
			if len(must) != len(c.wantMust) {
				t.Errorf("#64: must_change_password = %v, want %v", must, c.wantMust)
			}
			for _, w := range c.wantMust {
				if !secRevHas(must, w) {
					t.Errorf("#64: must_change_password = %v, want it to contain %q", must, w)
				}
			}

			checks := map[string]map[string]any{}
			rawChecks, _ := out["checks"].([]any)
			for _, raw := range rawChecks {
				m, _ := raw.(map[string]any)
				name, _ := m["name"].(string)
				checks[name] = m
			}
			neverCk, ok := checks["password_never_rotated"]
			if !ok {
				t.Fatalf("#64: password_never_rotated check is missing: %v", out["checks"])
			}
			if neverCk["status"] != c.wantNeverStatus {
				t.Errorf("#64: password_never_rotated check status = %v, want %s", neverCk["status"], c.wantNeverStatus)
			}
			mustCk, ok := checks["must_change_password"]
			if !ok {
				t.Fatalf("#64: must_change_password check is missing: %v", out["checks"])
			}
			if mustCk["status"] != c.wantMustStatus {
				t.Errorf("#64: must_change_password check status = %v, want %s", mustCk["status"], c.wantMustStatus)
			}
			neverDetail, _ := neverCk["detail"].(string)
			mustDetail, _ := mustCk["detail"].(string)
			for _, w := range c.wantNever {
				if !strings.Contains(neverDetail, w) {
					t.Errorf("#64: password_never_rotated detail = %q, want it to name %q", neverDetail, w)
				}
			}
			for _, w := range c.wantMust {
				if !strings.Contains(mustDetail, w) {
					t.Errorf("#64: must_change_password detail = %q, want it to name %q", mustDetail, w)
				}
			}
		})
	}
}
