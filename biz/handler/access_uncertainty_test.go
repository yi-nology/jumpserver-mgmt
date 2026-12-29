package handler

// #63: jms_user_access and jms_user_groups_list must say UNKNOWN when a
// permission/group read fails, instead of folding it into "no permission"
// or "holds none" (a false negative for an access review). The success path
// stays quiet: a note appears only when something could not be determined.

import (
	"net/http"
	"strings"
	"testing"

	"github.com/yi-nology/jumpserver-kit/pkg/reg"
	"github.com/yi-nology/jumpserver-kit/pkg/testsupport"
	"github.com/yi-nology/jumpserver-mgmt/internal/repository"
)

func TestUserAccessFlagsUnknownGrantSources(t *testing.T) {
	cases := []struct {
		name          string
		permList500   bool
		permDetail500 bool
		nodes500      bool
		wantNote      []string
		wantGrantedBy string // empty: granted_by must stay absent/empty
	}{
		{
			name:          "healthy read carries no note and attributes the grant",
			wantGrantedBy: "perm-one",
		},
		{
			name:          "permission detail failure is UNKNOWN, not no-grant",
			permDetail500: true,
			wantNote:      []string{"UNKNOWN", "perm-one", "500"},
		},
		{
			name:        "permission list failure is UNKNOWN, not no-grant",
			permList500: true,
			wantNote:    []string{"UNKNOWN", "500"},
		},
		{
			name:     "effective-assets failure is UNKNOWN, not no-grant",
			nodes500: true,
			wantNote: []string{"UNKNOWN", "perm-one", "500"},
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/api/v1/users/users/":
					qlJSON(w, map[string]any{"count": 1, "results": []map[string]any{
						{"id": "U1", "username": "alice", "name": "Alice", "is_active": true},
					}})
				case "/api/v1/perms/users/U1/assets/":
					qlJSON(w, map[string]any{"count": 1, "results": []map[string]any{
						{"id": "a1", "name": "web-01", "address": "10.0.0.1",
							"platform": map[string]any{"name": "Linux"}},
					}})
				case "/api/v1/perms/asset-permissions/":
					if c.permList500 {
						w.WriteHeader(http.StatusInternalServerError)
						qlJSON(w, map[string]any{"detail": "perms down"})
						return
					}
					qlJSON(w, map[string]any{"count": 1, "results": []map[string]any{
						{"id": "p1", "name": "perm-one"},
					}})
				case "/api/v1/perms/asset-permissions/p1/":
					if c.permDetail500 {
						w.WriteHeader(http.StatusInternalServerError)
						qlJSON(w, map[string]any{"detail": "detail down"})
						return
					}
					qlJSON(w, map[string]any{
						"id": "p1", "name": "perm-one",
						"users":       []map[string]any{{"id": "U1", "name": "alice"}},
						"user_groups": []any{},
						"assets":      []map[string]any{{"id": "a1", "name": "web-01"}},
						"nodes":       []any{},
					})
				case "/api/v1/users/groups/":
					qlJSON(w, map[string]any{"count": 0, "results": []any{}})
				case "/api/v1/assets/nodes/":
					if c.nodes500 {
						w.WriteHeader(http.StatusInternalServerError)
						qlJSON(w, map[string]any{"detail": "nodes down"})
						return
					}
					qlJSON(w, []any{})
				default:
					qlNotFound(w, r)
				}
			})
			cs := qlSession(t, handler, func(r *reg.Registry, cl *repository.Client) {
				RegisterOnboardingTools(r, cl)
			})
			out := testsupport.CallToolJSON(t, cs, "jms_user_access", map[string]any{"user": "alice"})

			note, _ := out["note"].(string)
			if len(c.wantNote) > 0 {
				if note == "" {
					t.Fatalf("#63: note is empty; a failed grant-source read was folded into the answer: %v", out)
				}
				for _, sub := range c.wantNote {
					if !strings.Contains(note, sub) {
						t.Errorf("#63: note = %q, want it to contain %q", note, sub)
					}
				}
			} else if note != "" {
				t.Errorf("#63: note = %q on a healthy read, want none", note)
			}

			assets, _ := out["assets"].([]any)
			if len(assets) != 1 {
				t.Fatalf("#63: assets = %v, want the reachable asset still listed", out["assets"])
			}
			a, _ := assets[0].(map[string]any)
			if a["name"] != "web-01" {
				t.Errorf("#63: asset = %v, want web-01", a)
			}
			got, _ := a["granted_by"].([]any)
			if c.wantGrantedBy != "" {
				if len(got) != 1 || got[0] != c.wantGrantedBy {
					t.Errorf("#63: granted_by = %v, want [%s]", got, c.wantGrantedBy)
				}
			} else if len(got) != 0 {
				t.Errorf("#63: granted_by = %v, want absent/empty while the read is UNKNOWN", got)
			}
		})
	}
}

func TestUserGroupsListNotesUnknownPermissions(t *testing.T) {
	cases := []struct {
		name          string
		permList500   bool
		permDetail500 bool
		wantNote      []string
		wantPerms     []string // empty: no assertion on permissions content
	}{
		{
			name:      "healthy read carries no note and lists the group grant",
			wantPerms: []string{"perm-one"},
		},
		{
			name:        "permission list failure is UNKNOWN, not holds-none",
			permList500: true,
			wantNote:    []string{"UNKNOWN", "listing asset permissions failed", "500"},
		},
		{
			name:          "permission detail failure is UNKNOWN, not holds-none",
			permDetail500: true,
			wantNote:      []string{"UNKNOWN", "perm-one", "500"},
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/api/v1/users/groups/":
					qlJSON(w, map[string]any{"count": 1, "results": []map[string]any{
						{"id": "g1", "name": "ops", "users": []string{"U1"}},
					}})
				case "/api/v1/users/users/":
					qlJSON(w, map[string]any{"count": 1, "results": []map[string]any{
						{"id": "U1", "username": "alice", "name": "Alice"},
					}})
				case "/api/v1/perms/asset-permissions/":
					if c.permList500 {
						w.WriteHeader(http.StatusInternalServerError)
						qlJSON(w, map[string]any{"detail": "perms down"})
						return
					}
					qlJSON(w, map[string]any{"count": 1, "results": []map[string]any{
						{"id": "p1", "name": "perm-one"},
					}})
				case "/api/v1/perms/asset-permissions/p1/":
					if c.permDetail500 {
						w.WriteHeader(http.StatusInternalServerError)
						qlJSON(w, map[string]any{"detail": "detail down"})
						return
					}
					qlJSON(w, map[string]any{
						"id": "p1", "name": "perm-one",
						"user_groups": []map[string]any{{"id": "g1", "name": "ops"}},
					})
				default:
					qlNotFound(w, r)
				}
			})
			cs := qlSession(t, handler, func(r *reg.Registry, cl *repository.Client) {
				RegisterGroupTools(r, cl)
			})
			out := testsupport.CallToolJSON(t, cs, "jms_user_groups_list", map[string]any{})

			note, _ := out["note"].(string)
			if len(c.wantNote) > 0 {
				if note == "" {
					t.Fatalf("#63: note is empty; a failed permission read was folded into permissions: []: %v", out)
				}
				for _, sub := range c.wantNote {
					if !strings.Contains(note, sub) {
						t.Errorf("#63: note = %q, want it to contain %q", note, sub)
					}
				}
			} else if note != "" {
				t.Errorf("#63: note = %q on a healthy read, want none", note)
			}

			items, _ := out["items"].([]any)
			if len(items) != 1 {
				t.Fatalf("#63: items = %v, want the group still listed", out["items"])
			}
			g, _ := items[0].(map[string]any)
			if c.wantPerms != nil {
				perms, _ := g["permissions"].([]any)
				if len(perms) != len(c.wantPerms) || len(perms) == 0 || perms[0] != c.wantPerms[0] {
					t.Errorf("#63: permissions = %v, want %v", g["permissions"], c.wantPerms)
				}
			}
		})
	}
}
