package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/yi-nology/jumpserver-kit/pkg/reg"
	"github.com/yi-nology/jumpserver-kit/pkg/testsupport"
	"github.com/yi-nology/jumpserver-mgmt/internal/repository"
	"github.com/yi-nology/jumpserver-mgmt/internal/service/policy"
)

// #37 / #38: the guard's whole value is the accuracy of "would the bastion
// refuse this?". A false negative sends the agent into a session that is
// about to be killed (or worse, one that is not), so every one of these
// cases used to report "no filter covers this command" while the bastion
// would have refused it.

const (
	guardFiltersPath = "/api/v1/acls/command-filter-acls/"
	guardGroupsPath  = "/api/v1/acls/command-groups/"
	usersPath        = "/api/v1/users/users/"
	profilePath      = "/api/v1/users/profile/"
)

// guardTestServer answers each path from routes; an empty body means the
// endpoint fails with 500 (to simulate a detail fetch that could not be read).
func guardTestServer(t *testing.T, routes map[string]string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, ok := routes[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		if body == "" {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func guardSession(t *testing.T, routes map[string]string) *mcp.ClientSession {
	t.Helper()
	srv := guardTestServer(t, routes)
	c := repository.NewBase(srv.URL, "t", nil)
	return testsupport.NewSession(t, "guard-test", reg.Options{Policy: policy.Table},
		func(r *reg.Registry) { RegisterCommandGuard(r, c) })
}

// #37: the filter detail may list command_groups as plain UUID strings (the
// command guard used to only accept objects and silently skipped these), and
// ignore_case must apply to regex groups as well.
func TestCommandGuardMatchesPlainUUIDCommandGroupsWithRegexIgnoreCase(t *testing.T) {
	cs := guardSession(t, map[string]string{
		guardGroupsPath:  "[" + "{\"id\":\"g2\",\"name\":\"regeo-ic\",\"type\":{\"value\":\"regex\",\"label\":\"Regex\"},\"content\":\"RM[ ]+-RF\",\"ignore_case\":true}" + "]",
		guardFiltersPath: "[" + "{\"id\":\"f1\",\"name\":\"no-rm\",\"is_active\":true,\"priority\":1}" + "]",
		guardFiltersPath + "f1/": "{\"id\":\"f1\",\"name\":\"no-rm\",\"action\":{\"value\":\"reject\",\"label\":\"Reject\"}," +
			"\"priority\":1,\"is_active\":true,\"users\":[],\"assets\":{\"type\":\"all\"},\"accounts\":[],\"command_groups\":[\"g2\"]}",
	})
	out := testsupport.CallToolJSON(t, cs, "jms_command_guard", map[string]any{"command": "rm -rf /"})
	if out["status"] != "fail" {
		t.Fatalf("status = %v, want fail (plain UUID command group + regex ignore_case): %v", out["status"], out)
	}
	if verdict, _ := out["verdict"].(string); !strings.Contains(verdict, "REFUSE") {
		t.Errorf("verdict does not say the command will be refused: %q", verdict)
	}
}

// #37: a regex Go cannot compile (PCRE lookahead) may still match on the
// bastion, so the guard must say it cannot verify — never "no filter covers".
func TestCommandGuardFailsClosedOnAPatternGoCannotCompile(t *testing.T) {
	cs := guardSession(t, map[string]string{
		guardGroupsPath:  "[" + "{\"id\":\"g1\",\"name\":\"pcre-group\",\"type\":{\"value\":\"regex\",\"label\":\"Regex\"},\"content\":\"rm(?=[ ]+-rf)\",\"ignore_case\":true}" + "]",
		guardFiltersPath: "[" + "{\"id\":\"f2\",\"name\":\"pcre-filter\",\"is_active\":true,\"priority\":1}" + "]",
		guardFiltersPath + "f2/": "{\"id\":\"f2\",\"name\":\"pcre-filter\",\"action\":{\"value\":\"reject\",\"label\":\"Reject\"}," +
			"\"priority\":1,\"is_active\":true,\"users\":[],\"assets\":{\"type\":\"all\"},\"accounts\":[],\"command_groups\":[\"g1\"]}",
	})
	out := testsupport.CallToolJSON(t, cs, "jms_command_guard", map[string]any{"command": "rm -rf /"})
	if out["status"] == "ok" {
		t.Fatalf("status = ok for an uncompilable regex: the guard claims safe when it cannot tell: %v", out)
	}
	if verdict, _ := out["verdict"].(string); !strings.Contains(verdict, "cannot verify") {
		t.Errorf("verdict does not say it cannot verify: %q", verdict)
	}
}

// #37: a filter whose detail could not be fetched used to be skipped in
// silence; it has to show up in the checks so the answer is not mistaken for
// "checked everything, nothing applies".
func TestCommandGuardReportsAFilterWhoseDetailCouldNotBeRead(t *testing.T) {
	cs := guardSession(t, map[string]string{
		guardGroupsPath:          "[]",
		guardFiltersPath:         "[" + "{\"id\":\"f3\",\"name\":\"unreadable\",\"is_active\":true,\"priority\":1}" + "]",
		guardFiltersPath + "f3/": "",
	})
	out := testsupport.CallToolJSON(t, cs, "jms_command_guard", map[string]any{"command": "rm -rf /"})
	if out["status"] == "ok" {
		t.Fatalf("status = ok although a filter detail could not be read: %v", out)
	}
	if verdict, _ := out["verdict"].(string); !strings.Contains(verdict, "cannot verify") {
		t.Errorf("verdict does not say it cannot verify: %q", verdict)
	}
}

// #38: with no user argument and no delegation identity, the guard used to
// leave UserID empty and silently skip every filter scoped to specific users.
// It has to resolve the credential's own user first.
func TestCommandGuardResolvesTheCallersUserWhenNoneWasGiven(t *testing.T) {
	cs := guardSession(t, map[string]string{
		guardGroupsPath:  "[" + "{\"id\":\"g3\",\"name\":\"rm-group\",\"type\":{\"value\":\"command\",\"label\":\"Command\"},\"content\":\"rm\",\"ignore_case\":true}" + "]",
		guardFiltersPath: "[" + "{\"id\":\"f4\",\"name\":\"alice-no-rm\",\"is_active\":true,\"priority\":1}" + "]",
		guardFiltersPath + "f4/": "{\"id\":\"f4\",\"name\":\"alice-no-rm\",\"action\":{\"value\":\"reject\",\"label\":\"Reject\"}," +
			"\"priority\":1,\"is_active\":true,\"users\":{\"type\":\"ids\",\"ids\":[\"u-alice\"]},\"assets\":{\"type\":\"all\"},\"accounts\":[],\"command_groups\":[\"g3\"]}",
		profilePath: "{\"username\":\"alice\",\"name\":\"Alice\",\"is_superuser\":false}",
		usersPath:   "[" + "{\"id\":\"u-alice\",\"username\":\"alice\"}" + "]",
	})
	out := testsupport.CallToolJSON(t, cs, "jms_command_guard", map[string]any{"command": "rm -rf /"})
	if out["status"] != "fail" {
		t.Fatalf("status = %v, want fail: the user-scoped filter must apply to the caller (alice): %v", out["status"], out)
	}
	if verdict, _ := out["verdict"].(string); !strings.Contains(verdict, "REFUSE") {
		t.Errorf("verdict does not say the command will be refused: %q", verdict)
	}
}

// #38: when the caller's user cannot be resolved at all, a user-scoped
// filter's applicability is unknown — the guard must warn instead of
// reporting "no filter covers this command".
func TestCommandGuardWarnsWhenTheCallerUserCannotBeResolved(t *testing.T) {
	cs := guardSession(t, map[string]string{
		guardGroupsPath:  "[" + "{\"id\":\"g3\",\"name\":\"rm-group\",\"type\":{\"value\":\"command\",\"label\":\"Command\"},\"content\":\"rm\",\"ignore_case\":true}" + "]",
		guardFiltersPath: "[" + "{\"id\":\"f5\",\"name\":\"scoped\",\"is_active\":true,\"priority\":1}" + "]",
		guardFiltersPath + "f5/": "{\"id\":\"f5\",\"name\":\"scoped\",\"action\":{\"value\":\"reject\",\"label\":\"Reject\"}," +
			"\"priority\":1,\"is_active\":true,\"users\":{\"type\":\"ids\",\"ids\":[\"u-alice\"]},\"assets\":{\"type\":\"all\"},\"accounts\":[],\"command_groups\":[\"g3\"]}",
		// no /users/profile/ and no /users/users/: the identity cannot be resolved
	})
	out := testsupport.CallToolJSON(t, cs, "jms_command_guard", map[string]any{"command": "rm -rf /"})
	if out["status"] == "ok" {
		t.Fatalf("status = ok although a user-scoped filter's applicability is unknown: %v", out)
	}
	if verdict, _ := out["verdict"].(string); !strings.Contains(verdict, "cannot verify") {
		t.Errorf("verdict does not say it cannot verify: %q", verdict)
	}
}

// #39: the schema description of ignore_case used to say the opposite of what
// the parameter does — an AI reading it would pass false to get
// case-insensitive matching and create a case-sensitive group.
func TestCmdgroupCreateSchemaSaysWhatIgnoreCaseMeans(t *testing.T) {
	c := repository.NewBase("http://127.0.0.1:1", "t", nil)
	cs := testsupport.NewSession(t, "filter-test", reg.Options{Policy: policy.Table},
		func(r *reg.Registry) { RegisterFilterTools(r, c) })
	list, err := cs.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatalf("list tools: %v", err)
	}
	var desc string
	for _, tool := range list.Tools {
		if tool.Name != "jms_cmdgroup_create" {
			continue
		}
		b, merr := json.Marshal(tool.InputSchema)
		if merr != nil {
			t.Fatalf("marshal input schema: %v", merr)
		}
		var schema struct {
			Properties map[string]struct {
				Description string "json:\"description\""
			} "json:\"properties\""
		}
		if uerr := json.Unmarshal(b, &schema); uerr != nil {
			t.Fatalf("unmarshal input schema: %v", uerr)
		}
		desc = schema.Properties["ignore_case"].Description
	}
	if desc == "" {
		t.Fatal("jms_cmdgroup_create has no ignore_case description")
	}
	if strings.Contains(desc, "case-sensitive matching; leave unset") || !strings.Contains(desc, "true = case-insensitive") {
		t.Errorf("the ignore_case description does not say true = case-insensitive: %q", desc)
	}
}
