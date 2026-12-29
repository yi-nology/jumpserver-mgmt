package repository

// #63: AccessSources used to swallow a per-permission detail failure, a
// group-detail failure and an EffectiveAssets failure with a bare continue,
// always answering (partial map, nil error). An access review reads that as
// "the user has no grant", a false negative. The tests pin that each failed
// per-object read is reported in the returned error while the part that did
// resolve is still returned.

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type accessFakeResp struct {
	status int
	body   any
}

func newAccessSourcesFake(t *testing.T, routes map[string]accessFakeResp) *Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		resp, ok := routes[r.URL.Path]
		if !ok {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"detail":"no such endpoint: "` + r.URL.Path + `"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if resp.status != 0 {
			w.WriteHeader(resp.status)
		}
		_ = json.NewEncoder(w).Encode(resp.body)
	}))
	t.Cleanup(srv.Close)
	return NewBase(srv.URL, "test-token", srv.Client())
}

func accessSourcesHealthyRoutes() map[string]accessFakeResp {
	return map[string]accessFakeResp{
		"/api/v1/perms/asset-permissions/": {body: map[string]any{"count": 2, "results": []map[string]any{
			{"id": "p1", "name": "perm-one"},
			{"id": "p2", "name": "perm-two"},
		}}},
		"/api/v1/perms/asset-permissions/p1/": {body: map[string]any{
			"id": "p1", "name": "perm-one",
			"users":       []map[string]any{{"id": "U1", "name": "alice"}},
			"user_groups": []any{},
			"assets":      []map[string]any{{"id": "a1", "name": "web-01"}},
			"nodes":       []any{},
		}},
		"/api/v1/perms/asset-permissions/p2/": {body: map[string]any{
			"id": "p2", "name": "perm-two",
			"users":       []map[string]any{{"id": "U1", "name": "alice"}},
			"user_groups": []any{},
			"assets":      []map[string]any{{"id": "a2", "name": "web-02"}},
			"nodes":       []any{},
		}},
		"/api/v1/users/groups/": {body: map[string]any{"count": 1, "results": []map[string]any{
			{"id": "g1", "name": "ops"},
		}}},
		"/api/v1/users/groups/g1/": {body: map[string]any{"id": "g1", "name": "ops", "users": []string{"U1"}}},
		"/api/v1/assets/nodes/":    {body: []any{}},
	}
}

func TestAccessSourcesReportsPerObjectFailures(t *testing.T) {
	cases := []struct {
		name      string
		mutate    func(routes map[string]accessFakeResp)
		wantSubs  []string // error must contain these; empty means no error
		wantAsset string   // asset that must still be attributed; empty for none
		wantPerm  string   // permission expected for wantAsset
	}{
		{
			name:   "healthy reads produce no error",
			mutate: func(map[string]accessFakeResp) {},
			// no error; check both assets below via wantAsset/wantPerm
			wantAsset: "web-01", wantPerm: "perm-one",
		},
		{
			name: "permission detail failure is reported, not swallowed",
			mutate: func(routes map[string]accessFakeResp) {
				routes["/api/v1/perms/asset-permissions/p1/"] = accessFakeResp{status: http.StatusInternalServerError, body: map[string]any{"detail": "boom"}}
			},
			wantSubs:  []string{"perm-one", "500"},
			wantAsset: "web-02", wantPerm: "perm-two",
		},
		{
			name: "effective assets failure is reported, not swallowed",
			mutate: func(routes map[string]accessFakeResp) {
				routes["/api/v1/perms/asset-permissions/"] = accessFakeResp{body: map[string]any{"count": 1, "results": []map[string]any{
					{"id": "p1", "name": "perm-one"},
				}}}
				routes["/api/v1/assets/nodes/"] = accessFakeResp{status: http.StatusInternalServerError, body: map[string]any{"detail": "nodes down"}}
			},
			wantSubs: []string{"effective assets of permission perm-one", "500"},
		},
		{
			name: "group detail failure is reported, not swallowed",
			mutate: func(routes map[string]accessFakeResp) {
				routes["/api/v1/perms/asset-permissions/"] = accessFakeResp{body: map[string]any{"count": 1, "results": []map[string]any{
					{"id": "p1", "name": "perm-one"},
				}}}
				routes["/api/v1/perms/asset-permissions/p1/"] = accessFakeResp{body: map[string]any{
					"id": "p1", "name": "perm-one",
					"users":       []any{},
					"user_groups": []map[string]any{{"id": "g1", "name": "ops"}},
					"assets":      []map[string]any{{"id": "a1", "name": "web-01"}},
					"nodes":       []any{},
				}}
				routes["/api/v1/users/groups/"] = accessFakeResp{body: map[string]any{"count": 1, "results": []map[string]any{
					{"id": "g1", "name": "ops"},
				}}}
				routes["/api/v1/users/groups/g1/"] = accessFakeResp{status: http.StatusInternalServerError, body: map[string]any{"detail": "group down"}}
			},
			wantSubs: []string{"user group g1", "500"},
		},
		{
			name: "group list failure does not short-circuit the group-held grant",
			mutate: func(routes map[string]accessFakeResp) {
				routes["/api/v1/perms/asset-permissions/"] = accessFakeResp{body: map[string]any{"count": 1, "results": []map[string]any{
					{"id": "p1", "name": "perm-one"},
				}}}
				routes["/api/v1/perms/asset-permissions/p1/"] = accessFakeResp{body: map[string]any{
					"id": "p1", "name": "perm-one",
					"users":       []any{},
					"user_groups": []map[string]any{{"id": "g1", "name": "ops"}},
					"assets":      []map[string]any{{"id": "a1", "name": "web-01"}},
					"nodes":       []any{},
				}}
				routes["/api/v1/users/groups/"] = accessFakeResp{status: http.StatusInternalServerError, body: map[string]any{"detail": "groups down"}}
			},
			wantAsset: "web-01", wantPerm: "perm-one",
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			routes := accessSourcesHealthyRoutes()
			c.mutate(routes)
			client := newAccessSourcesFake(t, routes)

			sources, err := client.AccessSources(context.Background(), "U1")
			if len(c.wantSubs) > 0 {
				if err == nil {
					t.Fatalf("AccessSources error = nil, want an error naming %v (sources=%v)", c.wantSubs, sources)
				}
				for _, sub := range c.wantSubs {
					if !strings.Contains(err.Error(), sub) {
						t.Errorf("error = %q, want it to contain %q", err.Error(), sub)
					}
				}
			} else if err != nil {
				t.Fatalf("AccessSources error = %v, want nil", err)
			}
			if c.wantAsset != "" {
				if !containsString(sources[c.wantAsset], c.wantPerm) {
					t.Errorf("sources[%q] = %v, want it to contain %q", c.wantAsset, sources[c.wantAsset], c.wantPerm)
				}
			}
			// A failed permission must not be reported as granted.
			if len(c.wantSubs) > 0 && c.wantPerm == "" && len(sources["web-01"]) > 0 {
				t.Errorf("sources[web-01] = %v, but its permission detail failed and must not be attributed", sources["web-01"])
			}
		})
	}
}

func containsString(xs []string, want string) bool {
	for _, x := range xs {
		if x == want {
			return true
		}
	}
	return false
}
