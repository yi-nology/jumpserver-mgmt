package handler

import (
	"context"
	"net/url"
	"strings"

	"github.com/yi-nology/jumpserver-mgmt/biz/model/jmsms"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/oekit/pkg/convert"
	"github.com/yi-nology/jumpserver-kit/model/jms"
	"github.com/yi-nology/jumpserver-kit/pkg/jmsapi"
	"github.com/yi-nology/jumpserver-kit/pkg/reg"
	"github.com/yi-nology/jumpserver-kit/pkg/render"
	"github.com/yi-nology/jumpserver-mgmt/internal/repository"
	"github.com/yi-nology/jumpserver-mgmt/internal/service"
)

func RegisterAuditTools(r *reg.Registry, c *repository.Client) {
	type sessionsArgs struct {
		Limit     int    `json:"limit,omitempty" jsonschema:"max rows (default 20)"`
		Asset     string `json:"asset,omitempty" jsonschema:"only sessions of this asset (address/name/uuid)"`
		UserName  string `json:"user,omitempty" jsonschema:"only sessions of this JumpServer user"`
		SearchRef string `json:"search,omitempty" jsonschema:"substring match on asset address or username"`
		Category  string `json:"category,omitempty" jsonschema:"filter by operation type: agent or user (JumpServer 5.3.0+)"`
	}
	reg.Add(r, &mcp.Tool{
		Name:         "jms_sessions_list",
		Description:  "List recent terminal sessions with user, asset, protocol, dates and whether a replay exists. Use it to find a session id for jms_session_transcript; jms_sessions_live is the other end of it (who is connected right now). On JumpServer 5.3.0+, category=agent|user separates agent-run sessions (login_from=AG) from human ones (agent-initiated human terminals are AH and count as user).",
		OutputSchema: render.Schema[render.ListOf[jmsms.SessionSummary]](),
	}, func(ctx context.Context, _ *mcp.CallToolRequest, args sessionsArgs) (*mcp.CallToolResult, any, error) {
		category := strings.ToLower(strings.TrimSpace(args.Category))
		if category != "" && category != "agent" && category != "user" {
			return render.Failf("category must be agent or user, got %q", args.Category)
		}
		q := url.Values{}
		if category != "" {
			// The filter is a 5.3.0 addition; sending it to an older deployment
			// would be silently ignored by django-filter (or rejected), so the
			// capability gate answers first.
			if err := requireCapability(ctx, c, jmsapi.CapLogCategory); err != nil {
				return render.Failf("%v", err)
			}
			q.Set("category", category)
		}
		rows, err := c.ListQuery(ctx, jmsapi.ResSessions, q)
		if err != nil {
			return render.Err(err)
		}
		var matcher *repository.AssetMatcher
		if args.Asset != "" {
			ids, meta, err := c.ResolveAssets(ctx, []string{args.Asset})
			if err != nil {
				return render.Err(err)
			}
			matcher = repository.NewAssetMatcher(ids, meta)
		}
		// filter → map → sort → truncate → count: render.ListSpec owns the
		// order and the three counting fields. Sorting before the cap is
		// what keeps the NEWEST rows rather than whichever rows the endpoint
		// returned first; total is how many matched the filters, before the
		// cap.
		return render.Text(render.ListSpec[map[string]any, jmsms.SessionSummary]{
			Rows: rows,
			Keep: func(s map[string]any) bool {
				if !matcher.Match(s) {
					return false
				}
				if args.UserName != "" && !repository.UserMatches(jmsapi.Str(s["user"]), args.UserName) {
					return false
				}
				if category != "" {
					agent := sessionIsAgent(s)
					if category == "agent" && !agent {
						return false
					}
					if category == "user" && agent {
						return false
					}
				}
				if args.SearchRef != "" {
					q := strings.ToLower(args.SearchRef)
					// The flat "name(address)" label carries both halves, so match
					// against it whole rather than against a parsed field that this
					// endpoint does not provide.
					blob := strings.ToLower(jmsapi.Str(s["asset"]) + " " + jmsapi.Str(s["user"]) +
						" " + jmsapi.Str(s["account"]))
					if !strings.Contains(blob, q) {
						return false
					}
				}
				return true
			},
			Map: func(s map[string]any) jmsms.SessionSummary {
				// The replay size is a byte count, and the contract says i64.
				var replaySize *int64
				if v := s["replay_size"]; v != nil {
					n := convert.AnyToInt64(v)
					replaySize = &n
				}
				return jmsms.SessionSummary{
					ID:            jmsapi.Str(s["id"]),
					User:          jmsapi.FieldStr(s["user"]),
					Asset:         jmsapi.FieldStr(jmsapi.AssetField(s, "name")),
					Address:       jmsapi.FieldStr(jmsapi.AssetField(s, "address")),
					AssetID:       jmsapi.FieldStr(jmsapi.AssetField(s, "id")),
					Account:       jmsapi.FieldStr(s["account"]),
					Protocol:      jmsapi.FieldStr(jmsapi.FieldName(s, "protocol")),
					Type:          jmsapi.FieldStr(jmsapi.Label(s, "type")),
					RemoteAddr:    jmsapi.FieldStr(s["remote_addr"]),
					DateStart:     jmsapi.FieldStr(s["date_start"]),
					DateEnd:       jmsapi.FieldStr(s["date_end"]),
					Duration:      jmsapi.FieldStr(s["duration"]),
					HasReplay:     jmsapi.FieldBool(s["has_replay"]),
					CanReplay:     jmsapi.FieldBool(s["can_replay"]),
					CommandAmount: jmsapi.FieldInt32(s["command_amount"]),
					ErrorReason:   jmsapi.FieldStr(jmsapi.Label(s, "error_reason")),
					IsSuccess:     jmsapi.FieldBool(s["is_success"]),
					LoginFrom:     jmsapi.FieldStr(jmsapi.Label(s, "login_from")),
					ReplaySize:    replaySize,
				}
			},
			Less:  func(a, b jmsms.SessionSummary) bool { return a.GetDateStart() > b.GetDateStart() },
			Limit: args.Limit,
			Def:   20,
			Max:   100,
			// has_command is false on every row this bastion returns even when
			// command_amount is 5, so it must not be offered as the signal for
			// "is there a transcript"; the count is the honest one.
			Note: "use command_amount for the transcript size -- the bastion's has_command flag reads false on every session here",
		}.Build())
	})

	type commandsArgs struct {
		Search   string `json:"search,omitempty" jsonschema:"substring match on the recorded command line"`
		Asset    string `json:"asset,omitempty" jsonschema:"only commands on this asset"`
		UserName string `json:"user,omitempty" jsonschema:"only commands from this JumpServer user"`
		Limit    int    `json:"limit,omitempty" jsonschema:"max rows (default 30)"`
	}
	reg.Add(r, &mcp.Tool{
		Name:         "jms_commands_search",
		Description:  "Search recorded session commands (the audit trail) and get EVERY match: the whole command log is read and filtered here, so a filter never silently truncates the trail. Filter by command text, asset or user. Rows carry the command but not its output -- use jms_command_audit when you need what came back.",
		OutputSchema: render.Schema[render.ListOf[jmsms.CommandSearchSummary]](),
	}, func(ctx context.Context, _ *mcp.CallToolRequest, args commandsArgs) (*mcp.CallToolResult, any, error) {
		// The whole command log is read and filtered here. The endpoint caps a
		// page at 200 rows and matches a user filter on one half of the
		// "name(username)" display, so a server-side query both truncated the
		// trail and answered "nothing" for a filter like "opsuser".
		recs, err := c.FetchCommands(ctx, nil)
		if err != nil {
			return render.Err(err)
		}
		var matcher *repository.AssetMatcher
		if args.Asset != "" {
			ids, meta, err := c.ResolveAssets(ctx, []string{args.Asset})
			if err != nil {
				return render.Err(err)
			}
			matcher = repository.NewAssetMatcher(ids, meta)
		}
		// filter → map → sort → truncate → count: render.ListSpec owns the
		// order and the counting.
		res := render.ListSpec[repository.CommandRecord, jmsms.CommandSearchSummary]{
			Rows: recs,
			Keep: func(r repository.CommandRecord) bool {
				if !matcher.MatchNameAddress(r.Asset, r.Address) {
					return false
				}
				if args.UserName != "" && !repository.UserMatches(r.User, args.UserName) {
					return false
				}
				if args.Search != "" {
					q := strings.ToLower(args.Search)
					blob := strings.ToLower(r.Input + " " + r.Output + " " + r.Asset + " " + r.User)
					if !strings.Contains(blob, q) {
						return false
					}
				}
				return true
			},
			Map: func(r repository.CommandRecord) jmsms.CommandSearchSummary {
				return jmsms.CommandSearchSummary{
					ID:         jms.Opt(r.ID),
					User:       jms.Opt(r.User),
					Asset:      jms.Opt(r.Asset),
					Address:    jms.Opt(r.Address),
					Account:    jms.Opt(r.Account),
					Session:    jms.Opt(r.Session),
					RemoteAddr: jms.Opt(r.RemoteAddr),
					Input:      jms.Opt(jmsapi.Truncate(redactSecrets(r.Input), 500)),
					RiskLevel:  jms.Opt(r.RiskLevel),
					DateStart:  jms.Opt(r.When),
				}
			},
			Less:  func(a, b jmsms.CommandSearchSummary) bool { return a.GetDateStart() > b.GetDateStart() },
			Limit: args.Limit,
			Def:   30,
			Max:   200,
		}.Build()
		// count / total / truncated are always present, so a caller never has
		// to guess whether a field exists: count is what came back, total is
		// how many matched, truncated says whether the list was cut.
		if res.Truncated {
			res.Note = "showing the newest " + jmsapi.Str(res.Count) + " of " +
				jmsapi.Str(res.Total) + " matching commands"
		}
		return render.Text(res)
	})

	type loginArgs struct {
		Limit    int    `json:"limit,omitempty" jsonschema:"max rows (default 30)"`
		UserName string `json:"user,omitempty" jsonschema:"only logins of this user"`
		Success  *bool  `json:"success,omitempty" jsonschema:"true for successful logins only, false for failures"`
	}
	reg.Add(r, &mcp.Tool{
		Name:         "jms_login_logs",
		Description:  "Query authentication logs: who logged in, from where, and failed attempts. Use to spot brute-force or stale sessions.",
		OutputSchema: render.Schema[render.ListOf[jmsms.LoginLogSummary]](),
	}, func(ctx context.Context, _ *mcp.CallToolRequest, args loginArgs) (*mcp.CallToolResult, any, error) {
		q := url.Values{"ordering": {"-date_created"}}
		if args.UserName != "" {
			q.Set("username", args.UserName)
		}
		if args.Success != nil {
			q.Set("success", jmsapi.Str(*args.Success))
		}
		// listAll, not a one-shot page_size request: the endpoint ignores
		// page_size and answers with its own cap of 200 rows, so the limit has
		// to be applied on this side or the caller gets 200 rows whatever they
		// asked for.
		rows, err := c.ListQuery(ctx, jmsapi.ResLoginLogs, q)
		if err != nil {
			return render.Err(err)
		}
		// filter → map → sort → truncate → count: render.ListSpec owns the
		// counting. Less is nil: the server answers in -date_created order
		// and that order is the answer.
		res := render.ListSpec[map[string]any, jmsms.LoginLogSummary]{
			Rows: rows,
			// The success argument is enforced HERE as well as on the server
			// (#42): the server-side parameter was not what decided the answer,
			// and a local fallback keeps the list honest when it is ignored.
			Keep: func(l map[string]any) bool {
				if args.Success == nil {
					return true
				}
				ok, known := service.LoginSucceeded(l)
				return known && ok == *args.Success
			},
			Map: func(l map[string]any) jmsms.LoginLogSummary {
				// /audits/login-logs/ names its fields ip / datetime and carries
				// backend as a plain string, unlike /audits/operate-logs/ which
				// uses remote_addr / datetime and a labelled object. Reading the
				// login log under the operate-log names silently yields nulls.
				//
				// status is {"value": true, "label": "Success"} on the live
				// endpoint — value is a BOOL. Comparing its string form with
				// "success" marked every good login failed (#42).
				success, _ := service.LoginSucceeded(l)
				return jmsms.LoginLogSummary{
					Username:    jms.Opt(jmsapi.Str(l["username"])),
					Success:     jms.OptBool(success),
					Backend:     jms.Opt(jmsapi.FieldName(l, "backend")),
					RemoteAddr:  jms.Opt(jmsapi.Str(l["ip"])),
					UserAgent:   jms.Opt(jmsapi.Truncate(jmsapi.Str(l["user_agent"]), 120)),
					DateCreated: jms.Opt(jmsapi.Str(l["datetime"])),
				}
			},
			Limit: args.Limit,
			Def:   30,
			Max:   200,
		}.Build()
		if res.Truncated {
			res.Note = "showing the first " + jmsapi.Str(res.Count) + " of " +
				jmsapi.Str(res.Total) + " login rows; narrow with user or success"
		}
		return render.Text(res)
	})
}

// sessionIsAgent reports whether a session row was executed by an Agent / MCP
// client (login_from=AG). Agent-initiated HUMAN terminals are login_from=AH and
// count as user operations (JumpServer 5.3's category=user filter excludes
// only AG).
func sessionIsAgent(s map[string]any) bool {
	for _, v := range []string{jmsapi.Label(s, "login_from"), jmsapi.Display(s, "login_from")} {
		switch strings.ToLower(strings.TrimSpace(v)) {
		case "ag", "agent":
			return true
		}
	}
	return false
}
