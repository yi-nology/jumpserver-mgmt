package repository

// #62: ResolveNodePaths used to fold "exact match" and "suffix match" into
// ONE pass and stop at the first hit, so a suffix hit that happened to be
// listed first won over the exact node. Because the answer is used by write
// paths (asset move, permission node scope, asset create), the wrong node
// was silently targeted. The resolution is now two passes: exact first,
// then suffix; a suffix with more than one candidate is refused with the
// candidates named instead of picking the first row.

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

func TestResolveNodePathsPrefersExactAndRefusesAmbiguity(t *testing.T) {
	twoScopes := []map[string]any{
		{"id": "N1", "full_value": "/DEV/prod/app"},
		{"id": "N2", "full_value": "/prod/app"},
	}
	onePath := []map[string]any{
		{"id": "N1", "full_value": "/DEV/prod/app"},
	}
	studio := []map[string]any{
		{"id": "N3", "full_value": "/DEFAULT/Studio"},
	}

	cases := []struct {
		name    string
		rows    []map[string]any
		paths   []string
		want    []string
		wantErr []string // substrings the error must carry; empty means success
	}{
		{
			name: "exact match wins over an earlier suffix hit",
			rows: twoScopes, paths: []string{"/prod/app"},
			want: []string{"N2"},
		},
		{
			name: "exact match wins when the request omits the leading slash",
			rows: twoScopes, paths: []string{"prod/app"},
			want: []string{"N2"},
		},
		{
			name: "trailing slash is normalised before matching",
			rows: twoScopes, paths: []string{"/prod/app/"},
			want: []string{"N2"},
		},
		{
			name: "exact match is case-insensitive",
			rows: studio, paths: []string{"/default/studio"},
			want: []string{"N3"},
		},
		{
			name: "a unique suffix match still resolves",
			rows: onePath, paths: []string{"/prod/app"},
			want: []string{"N1"},
		},
		{
			name: "more than one suffix candidate is refused, not guessed",
			rows: twoScopes, paths: []string{"/app"},
			wantErr: []string{"ambiguous", "/DEV/prod/app", "N1", "/prod/app", "N2"},
		},
		{
			name: "unknown path still names the request",
			rows: twoScopes, paths: []string{"/nope"},
			wantErr: []string{"no such node: /nope"},
		},
		{
			name: "each path resolves independently and keeps order",
			rows: twoScopes, paths: []string{"/prod/app", "/DEV/prod/app"},
			want: []string{"N2", "N1"},
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			body, err := json.Marshal(c.rows)
			if err != nil {
				t.Fatalf("marshal fixture: %v", err)
			}
			var seen []*http.Request
			client := newRepoClient(t, map[string]string{
				"/api/v1/assets/nodes/": string(body),
			}, &seen)
			got, err := client.ResolveNodePaths(context.Background(), c.paths)
			if len(c.wantErr) > 0 {
				if err == nil {
					t.Fatalf("ResolveNodePaths(%v) = %v, want an error naming %v", c.paths, got, c.wantErr)
				}
				for _, sub := range c.wantErr {
					if !strings.Contains(err.Error(), sub) {
						t.Errorf("error = %q, want it to contain %q", err.Error(), sub)
					}
				}
				return
			}
			if err != nil {
				t.Fatalf("ResolveNodePaths(%v) error = %v, want %v", c.paths, err, c.want)
			}
			if strings.Join(got, ",") != strings.Join(c.want, ",") {
				t.Errorf("ResolveNodePaths(%v) = %v, want %v", c.paths, got, c.want)
			}
			if len(seen) != 1 {
				t.Errorf("node list requested %d times, want once", len(seen))
			}
		})
	}
}
