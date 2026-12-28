package handler

// Agent / MCP audit tools (JumpServer 5.3.0+).
//
// JumpServer 5.3.0 introduced audited Agent / MCP access: users authorize
// MCP clients, the agent acts on assets under the user's permissions, and
// every logical session and operation is recorded under
// /terminal/agent/audit/. These tools are read-only views of that trail.
//
// ⚠️ The endpoints do NOT exist before 5.3.0: on 5.2.1 (the live v5 bastion
// this repository talks to) they answer 404, and on v4 there is no Agent /
// MCP feature at all. The handlers therefore ask the capability model FIRST
// (CapAgentAudit / CapAgentClients) and return the shared refusal sentence
// from pkg/jmsapi when the deployment does not have it — a raw 404 would
// read like a broken route instead of "this release cannot do that".
//
// ⚠️ The two audit lists have independent RBAC permissions
// (terminal.view_agentsession for sessions, terminal.view_agentaction for
// actions). A token may list one and get 403 on the other; the failure is
// passed through as the API's own error, not turned into "no rows".
//
// Filtering is local, like the other forensic list tools in this repository:
// the endpoints declare filters, but an undeclared/misnamed parameter is
// silently ignored by django-filter, and a forensic tool that answers
// "nothing" when the filter did not apply is a false negative. The endpoint
// is walked in full (the walker now also handles its 100-row page clamp) and
// narrowed here.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/yi-nology/jumpserver-kit/model/jms"
	"github.com/yi-nology/jumpserver-kit/pkg/jmsapi"
	"github.com/yi-nology/jumpserver-kit/pkg/reg"
	"github.com/yi-nology/jumpserver-kit/pkg/render"
	"github.com/yi-nology/jumpserver-mgmt/biz/model/jmsms"
	"github.com/yi-nology/jumpserver-mgmt/internal/repository"
)

// requireCapability returns the shared refusal when the deployment does not
// positively have the capability.
//
// The gate is Present (not MayPresent): these are read tools, and calling a
// route that may not exist (an unknown release) is worse than saying "this
// could not be established". The wording comes from pkg/jmsapi so all the
// capability refusals read the same.
func requireCapability(ctx context.Context, c *repository.Client, cap jmsapi.Capability) error {
	state := c.Profile(ctx).State(cap)
	if state == jmsapi.CapabilityPresent {
		return nil
	}
	reason := jmsapi.Reason(cap, state)
	if advice := jmsapi.Advice(cap, state); advice != "" {
		return fmt.Errorf("%s; %s", reason, advice)
	}
	return errors.New(reason)
}

// rowAssetMatcher wraps an Agent audit row's asset fields into the shape
// jmsapi.AssetField / repository.AssetMatcher understand: the audit rows carry
// flat asset_id/asset_name/asset_address, while the matcher reads a nested
// asset object (or the flat id).
func rowAssetMatcher(row map[string]any) map[string]any {
	return map[string]any{"asset": map[string]any{
		"id":      jmsapi.Str(row["asset_id"]),
		"name":    jmsapi.Str(row["asset_name"]),
		"address": jmsapi.Str(row["asset_address"]),
	}}
}

// agentAssetFilter is the asset filter for Agent audit rows. When the named
// asset is still in the bastion's list it uses the shared AssetMatcher (id /
// name / address); when the asset has been deleted (ErrAssetNotFound) it
// falls back to matching the label the audit row carries, with a note — the
// same rule jms_file_transfers and jms_asset_evidence follow, so history of a
// deleted machine is still searchable.
type agentAssetFilter struct {
	matcher *repository.AssetMatcher
	ref     string
	note    string
}

func resolveAgentAssetFilter(ctx context.Context, c *repository.Client, ref string) (*agentAssetFilter, error) {
	f := &agentAssetFilter{ref: strings.ToLower(strings.TrimSpace(ref))}
	if ref == "" {
		return f, nil
	}
	ids, meta, err := c.ResolveAssets(ctx, []string{ref})
	switch {
	case err == nil:
		f.matcher = repository.NewAssetMatcher(ids, meta)
	case errors.Is(err, jmsapi.ErrAssetNotFound):
		f.note = "the asset is not in the bastion's list (" + err.Error() +
			"); the trail was searched by the label its own records carry"
	default:
		return nil, err
	}
	return f, nil
}

func (f *agentAssetFilter) match(s map[string]any) bool {
	if f == nil {
		return true
	}
	if f.matcher != nil {
		return f.matcher.Match(rowAssetMatcher(s))
	}
	if f.ref == "" {
		return true
	}
	// f.ref was lowercased by resolveAgentAssetFilter, so fold the row's
	// fields the same way -- and look at the id too: a deleted asset asked
	// for by its UUID used to match nothing (#46).
	return strings.ToLower(strings.TrimSpace(jmsapi.Str(s["asset_name"]))) == f.ref ||
		strings.ToLower(strings.TrimSpace(jmsapi.Str(s["asset_address"]))) == f.ref ||
		strings.EqualFold(jmsapi.Str(s["asset_id"]), f.ref)
}

// sinceDate reads a "since" argument once. An unreadable date is refused
// rather than treated as "no filter": "no rows" and "your date is nonsense"
// are different claims for a forensic tool.
func sinceDate(raw string) (string, error) {
	if strings.TrimSpace(raw) == "" {
		return "", nil
	}
	d := normDate(raw)
	if d == "" {
		return "", fmt.Errorf("cannot read since=%q; use 2026-12-20 or 2026/12/20", raw)
	}
	return d, nil
}

// compactAuditResult renders an audit row's result value as a short, redacted
// string. The audit API stores structured results (command output, error
// objects); a raw object does not fit the contract's string row and may carry
// credential-shaped text.
func compactAuditResult(v any, max int) string {
	if v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return jmsapi.Truncate(redactSecrets(s), max)
	}
	b, err := json.Marshal(v)
	if err != nil {
		return ""
	}
	return jmsapi.Truncate(redactSecrets(string(b)), max)
}

func RegisterAgentTools(r *reg.Registry, c *repository.Client) {
	registerAgentSessions(r, c)
	registerAgentActions(r, c)
	registerAgentClients(r, c)
	registerSecurityOverview(r, c)
	registerUserCredentials(r, c)
}

func registerAgentSessions(r *reg.Registry, c *repository.Client) {
	type agentSessionsArgs struct {
		User     string `json:"user,omitempty" jsonschema:"only sessions authorized by this JumpServer user"`
		Asset    string `json:"asset,omitempty" jsonschema:"only sessions on this asset (address/name/uuid)"`
		Status   string `json:"status,omitempty" jsonschema:"agent session status: awaiting_approval, ready, rejected, closed"`
		ClientID string `json:"client_id,omitempty" jsonschema:"only sessions from this MCP client id"`
		Protocol string `json:"protocol,omitempty" jsonschema:"only sessions using this protocol (ssh, mysql, ...)"`
		Account  string `json:"account,omitempty" jsonschema:"only sessions using this asset account"`
		OrgID    string `json:"org_id,omitempty" jsonschema:"only sessions in this organization id"`
		Since    string `json:"since,omitempty" jsonschema:"only sessions created at or after this date, e.g. 2026-12-20"`
		Search   string `json:"search,omitempty" jsonschema:"substring match on user, asset, account, client or status"`
		Limit    int    `json:"limit,omitempty" jsonschema:"max rows (default 30)"`
	}
	reg.Add(r, &mcp.Tool{
		Name: "jms_agent_sessions",
		Description: "List JumpServer 5.3.0+ Agent / MCP audit sessions: which user authorized which MCP client " +
			"to reach which asset, under what protocol and account, and whether the session is still ready or closed. " +
			"Requires JumpServer 5.3.0+ and terminal.view_agentsession. Use jms_agent_actions for what each session did; " +
			"jms_sessions_list is the ordinary user-session trail (Agent-initiated human terminals appear there as login_from=AH).",
		OutputSchema: render.Schema[render.ListOf[jmsms.AgentSessionAudit]](),
	}, func(ctx context.Context, _ *mcp.CallToolRequest, args agentSessionsArgs) (*mcp.CallToolResult, any, error) {
		if err := requireCapability(ctx, c, jmsapi.CapAgentAudit); err != nil {
			return render.Failf("%v", err)
		}
		rows, serverTotal, err := c.ListCounted(ctx, jmsapi.ResAgentAuditSessions, nil)
		if err != nil {
			return render.Err(err)
		}
		matcher, err := resolveAgentAssetFilter(ctx, c, args.Asset)
		if err != nil {
			return render.Err(err)
		}
		since, err := sinceDate(args.Since)
		if err != nil {
			return render.Failf("%v", err)
		}
		q := strings.ToLower(strings.TrimSpace(args.Search))
		status := strings.ToLower(strings.TrimSpace(args.Status))
		res := render.ListSpec[map[string]any, jmsms.AgentSessionAudit]{
			Rows: rows,
			Keep: func(s map[string]any) bool {
				if !matcher.match(s) {
					return false
				}
				if args.OrgID != "" && !strings.EqualFold(jmsapi.Str(s["org_id"]), args.OrgID) {
					return false
				}
				if since != "" {
					if d := normDate(jmsapi.Str(s["date_created"])); d == "" || d < since {
						return false
					}
				}
				if args.User != "" && !repository.UserMatches(jmsapi.Str(firstNonEmpty(s, "user_display", "user")), args.User) {
					return false
				}
				if status != "" && !strings.EqualFold(jmsapi.Str(s["status"]), status) &&
					!strings.EqualFold(jmsapi.Str(s["status_display"]), status) {
					return false
				}
				if args.ClientID != "" && !strings.EqualFold(jmsapi.Str(s["client_id"]), args.ClientID) {
					return false
				}
				if args.Protocol != "" && !strings.EqualFold(jmsapi.Str(s["protocol"]), args.Protocol) {
					return false
				}
				if args.Account != "" && !strings.Contains(strings.ToLower(
					jmsapi.Str(s["account"])+" "+jmsapi.Str(s["account_name"])), strings.ToLower(args.Account)) {
					return false
				}
				if q != "" {
					blob := strings.ToLower(strings.Join([]string{
						jmsapi.Str(s["id"]), jmsapi.Str(firstNonEmpty(s, "user_display", "user")),
						jmsapi.Str(s["client_id"]), jmsapi.Str(s["asset_name"]), jmsapi.Str(s["asset_address"]),
						jmsapi.Str(s["account"]), jmsapi.Str(s["account_name"]), jmsapi.Str(s["protocol"]),
						jmsapi.Str(s["status"]), jmsapi.Str(s["status_display"]), jmsapi.Str(s["terminal_session_id"]),
					}, " "))
					if !strings.Contains(blob, q) {
						return false
					}
				}
				return true
			},
			Map: func(s map[string]any) jmsms.AgentSessionAudit {
				return jmsms.AgentSessionAudit{
					ID:                jmsapi.Str(s["id"]),
					UserID:            jmsapi.FieldStr(s["user_id"]),
					User:              jmsapi.FieldStr(firstNonEmpty(s, "user_display", "user")),
					OrgID:             jmsapi.FieldStr(s["org_id"]),
					ClientID:          jmsapi.FieldStr(s["client_id"]),
					AssetID:           jmsapi.FieldStr(s["asset_id"]),
					AssetName:         jmsapi.FieldStr(s["asset_name"]),
					AssetAddress:      jmsapi.FieldStr(s["asset_address"]),
					Account:           jmsapi.FieldStr(s["account"]),
					AccountName:       jmsapi.FieldStr(s["account_name"]),
					Protocol:          jmsapi.FieldStr(s["protocol"]),
					Status:            jmsapi.FieldStr(s["status"]),
					StatusDisplay:     jmsapi.FieldStr(s["status_display"]),
					TerminalSessionID: jmsapi.FieldStr(s["terminal_session_id"]),
					DateCreated:       jmsapi.FieldStr(s["date_created"]),
					DateExpires:       jmsapi.FieldStr(s["date_expires"]),
				}
			},
			Less:  func(a, b jmsms.AgentSessionAudit) bool { return a.GetDateCreated() > b.GetDateCreated() },
			Limit: args.Limit,
			Def:   30,
			Max:   100,
		}.Build()
		notes := []string{}
		if res.Truncated {
			notes = append(notes, "showing the newest "+jmsapi.Str(res.Count)+" of "+
				jmsapi.Str(res.Total)+" matching agent sessions")
		}
		if serverTotal > len(rows) {
			notes = append(notes, "only "+jmsapi.Str(len(rows))+" of the "+jmsapi.Str(serverTotal)+
				" agent sessions the bastion holds were read; older sessions may exist and are NOT in this answer")
		}
		if matcher.note != "" {
			notes = append(notes, matcher.note)
		}
		res.Note = strings.Join(notes, "; ")
		return render.Text(res)
	})
}

func registerAgentActions(r *reg.Registry, c *repository.Client) {
	type agentActionsArgs struct {
		SessionID string `json:"session_id,omitempty" jsonschema:"only actions of this agent session id"`
		Kind      string `json:"kind,omitempty" jsonschema:"operation kind: connect_asset, execute_command, file_read, file_write, file_upload, ..."`
		Status    string `json:"status,omitempty" jsonschema:"action status: queued, running, succeeded, failed, cancelled, awaiting_approval, ..."`
		User      string `json:"user,omitempty" jsonschema:"only actions authorized by this JumpServer user"`
		Asset     string `json:"asset,omitempty" jsonschema:"only actions on this asset (address/name/uuid)"`
		ClientID  string `json:"client_id,omitempty" jsonschema:"only actions from this MCP client id"`
		Protocol  string `json:"protocol,omitempty" jsonschema:"only actions using this protocol"`
		Account   string `json:"account,omitempty" jsonschema:"only actions using this asset account"`
		OrgID     string `json:"org_id,omitempty" jsonschema:"only actions in this organization id"`
		Since     string `json:"since,omitempty" jsonschema:"only actions created at or after this date, e.g. 2026-12-20"`
		Search    string `json:"search,omitempty" jsonschema:"substring match on user, asset, client, kind, status or result"`
		Limit     int    `json:"limit,omitempty" jsonschema:"max rows (default 50)"`
	}
	reg.Add(r, &mcp.Tool{
		Name: "jms_agent_actions",
		Description: "List JumpServer 5.3.0+ Agent / MCP audit actions (operations an agent ran: connect, execute_command, " +
			"file_read/write/upload, open_terminal): who authorized it, which asset/account, the operation kind, status and a " +
			"redacted result summary. Requires JumpServer 5.3.0+ and terminal.view_agentaction (independent of session audit). " +
			"Use session_id to see one agent session's operations.",
		OutputSchema: render.Schema[render.ListOf[jmsms.AgentActionAudit]](),
	}, func(ctx context.Context, _ *mcp.CallToolRequest, args agentActionsArgs) (*mcp.CallToolResult, any, error) {
		if err := requireCapability(ctx, c, jmsapi.CapAgentAudit); err != nil {
			return render.Failf("%v", err)
		}
		rows, serverTotal, err := c.ListCounted(ctx, jmsapi.ResAgentAuditActions, nil)
		if err != nil {
			return render.Err(err)
		}
		matcher, err := resolveAgentAssetFilter(ctx, c, args.Asset)
		if err != nil {
			return render.Err(err)
		}
		since, err := sinceDate(args.Since)
		if err != nil {
			return render.Failf("%v", err)
		}
		q := strings.ToLower(strings.TrimSpace(args.Search))
		kind := strings.ToLower(strings.TrimSpace(args.Kind))
		status := strings.ToLower(strings.TrimSpace(args.Status))
		res := render.ListSpec[map[string]any, jmsms.AgentActionAudit]{
			Rows: rows,
			Keep: func(s map[string]any) bool {
				if args.SessionID != "" && !strings.EqualFold(jmsapi.Str(s["session_id"]), args.SessionID) {
					return false
				}
				if !matcher.match(s) {
					return false
				}
				if args.OrgID != "" && !strings.EqualFold(jmsapi.Str(s["org_id"]), args.OrgID) {
					return false
				}
				if since != "" {
					if d := normDate(jmsapi.Str(s["date_created"])); d == "" || d < since {
						return false
					}
				}
				if args.User != "" && !repository.UserMatches(jmsapi.Str(firstNonEmpty(s, "user_display", "user")), args.User) {
					return false
				}
				if kind != "" && !strings.EqualFold(jmsapi.Str(s["kind"]), kind) &&
					!strings.EqualFold(jmsapi.Str(s["kind_display"]), kind) {
					return false
				}
				if status != "" && !strings.EqualFold(jmsapi.Str(s["status"]), status) &&
					!strings.EqualFold(jmsapi.Str(s["status_display"]), status) {
					return false
				}
				if args.ClientID != "" && !strings.Contains(strings.ToLower(jmsapi.Str(s["client_id"])), strings.ToLower(args.ClientID)) {
					return false
				}
				if args.Protocol != "" && !strings.EqualFold(jmsapi.Str(s["protocol"]), args.Protocol) {
					return false
				}
				if args.Account != "" && !strings.Contains(strings.ToLower(
					jmsapi.Str(s["account"])+" "+jmsapi.Str(s["account_name"])), strings.ToLower(args.Account)) {
					return false
				}
				if q != "" {
					blob := strings.ToLower(strings.Join([]string{
						jmsapi.Str(s["id"]), jmsapi.Str(s["session_id"]),
						jmsapi.Str(firstNonEmpty(s, "user_display", "user")), jmsapi.Str(s["client_id"]),
						jmsapi.Str(s["asset_name"]), jmsapi.Str(s["asset_address"]),
						jmsapi.Str(s["account"]), jmsapi.Str(s["account_name"]), jmsapi.Str(s["protocol"]),
						jmsapi.Str(s["kind"]), jmsapi.Str(s["kind_display"]),
						jmsapi.Str(s["status"]), jmsapi.Str(s["status_display"]),
						compactAuditResult(s["result"], 400),
					}, " "))
					if !strings.Contains(blob, q) {
						return false
					}
				}
				return true
			},
			Map: func(s map[string]any) jmsms.AgentActionAudit {
				out := jmsms.AgentActionAudit{
					ID:                jmsapi.Str(s["id"]),
					SessionID:         jmsapi.FieldStr(s["session_id"]),
					UserID:            jmsapi.FieldStr(s["user_id"]),
					User:              jmsapi.FieldStr(firstNonEmpty(s, "user_display", "user")),
					OrgID:             jmsapi.FieldStr(s["org_id"]),
					ClientID:          jmsapi.FieldStr(s["client_id"]),
					AssetID:           jmsapi.FieldStr(s["asset_id"]),
					AssetName:         jmsapi.FieldStr(s["asset_name"]),
					AssetAddress:      jmsapi.FieldStr(s["asset_address"]),
					Account:           jmsapi.FieldStr(s["account"]),
					AccountName:       jmsapi.FieldStr(s["account_name"]),
					Protocol:          jmsapi.FieldStr(s["protocol"]),
					Kind:              jmsapi.FieldStr(s["kind"]),
					KindDisplay:       jmsapi.FieldStr(s["kind_display"]),
					Status:            jmsapi.FieldStr(s["status"]),
					StatusDisplay:     jmsapi.FieldStr(s["status_display"]),
					TerminalSessionID: jmsapi.FieldStr(s["terminal_session_id"]),
					RequestHash:       jmsapi.FieldStr(s["request_hash"]),
					CancelRequested:   jmsapi.FieldBool(s["cancel_requested"]),
					DateCreated:       jmsapi.FieldStr(s["date_created"]),
					DateStarted:       jmsapi.FieldStr(s["date_started"]),
					DateFinished:      jmsapi.FieldStr(s["date_finished"]),
					ResultExpiresAt:   jmsapi.FieldStr(s["result_expires_at"]),
				}
				if result := compactAuditResult(s["result"], 1200); result != "" {
					out.Result = jms.Opt(result)
				}
				return out
			},
			Less:  func(a, b jmsms.AgentActionAudit) bool { return a.GetDateCreated() > b.GetDateCreated() },
			Limit: args.Limit,
			Def:   50,
			Max:   100,
		}.Build()
		notes := []string{}
		if res.Truncated {
			notes = append(notes, "showing the newest "+jmsapi.Str(res.Count)+" of "+
				jmsapi.Str(res.Total)+" matching agent actions")
		}
		if serverTotal > len(rows) {
			notes = append(notes, "only "+jmsapi.Str(len(rows))+" of the "+jmsapi.Str(serverTotal)+
				" agent actions the bastion holds were read; older actions may exist and are NOT in this answer")
		}
		if matcher.note != "" {
			notes = append(notes, matcher.note)
		}
		res.Note = strings.Join(notes, "; ")
		return render.Text(res)
	})
}

func registerAgentClients(r *reg.Registry, c *repository.Client) {
	type agentClientsArgs struct {
		Search string `json:"search,omitempty" jsonschema:"substring match on client name or client id"`
		Status string `json:"status,omitempty" jsonschema:"active or expired"`
		Limit  int    `json:"limit,omitempty" jsonschema:"max rows (default 20)"`
	}
	reg.Add(r, &mcp.Tool{
		Name: "jms_agent_clients_list",
		Description: "List the MCP clients the CALLING user has authorized on JumpServer 5.3.0+ (name, client id, status, " +
			"authorization expiry). This is a personal inventory — it never lists another user's clients and cannot revoke them. " +
			"Requires JumpServer 5.3.0+; a 403/404 on older releases is reported by the capability gate before any call.",
		OutputSchema: render.Schema[render.ListOf[jmsms.AgentClient]](),
	}, func(ctx context.Context, _ *mcp.CallToolRequest, args agentClientsArgs) (*mcp.CallToolResult, any, error) {
		if err := requireCapability(ctx, c, jmsapi.CapAgentClients); err != nil {
			return render.Failf("%v", err)
		}
		rows, serverTotal, err := c.ListCounted(ctx, jmsapi.ResUserAgentClients, nil)
		if err != nil {
			return render.Err(err)
		}
		q := strings.ToLower(strings.TrimSpace(args.Search))
		status := strings.ToLower(strings.TrimSpace(args.Status))
		res := render.ListSpec[map[string]any, jmsms.AgentClient]{
			Rows: rows,
			Keep: func(s map[string]any) bool {
				if status != "" && !strings.EqualFold(jmsapi.Str(s["status"]), status) {
					return false
				}
				if q != "" {
					blob := strings.ToLower(jmsapi.Str(s["id"]) + " " + jmsapi.Str(s["name"]) + " " + jmsapi.Str(s["client_id"]))
					if !strings.Contains(blob, q) {
						return false
					}
				}
				return true
			},
			Map: func(s map[string]any) jmsms.AgentClient {
				return jmsms.AgentClient{
					ID:        jmsapi.Str(s["id"]),
					Name:      jmsapi.FieldStr(s["name"]),
					ClientID:  jmsapi.FieldStr(s["client_id"]),
					Status:    jmsapi.FieldStr(s["status"]),
					ExpiresAt: jmsapi.FieldStr(s["expires_at"]),
				}
			},
			Limit: args.Limit,
			Def:   20,
			Max:   100,
		}.Build()
		notes := []string{}
		if res.Truncated {
			notes = append(notes, "showing "+jmsapi.Str(res.Count)+" of "+jmsapi.Str(res.Total)+" matching clients")
		}
		if serverTotal > len(rows) {
			notes = append(notes, "only "+jmsapi.Str(len(rows))+" of the "+jmsapi.Str(serverTotal)+
				" clients the bastion holds were read")
		}
		res.Note = strings.Join(notes, "; ")
		return render.Text(res)
	})
}

// nestedMap returns a nested object from a raw row, or nil when it is absent
// or not an object.
func nestedMap(m map[string]any, key string) map[string]any {
	if v, ok := m[key].(map[string]any); ok {
		return v
	}
	return nil
}

// registerSecurityOverview reads the 5.3 personal security overview
// (/authentication/security-overview/). It is the caller's own metadata:
// login/asset session counts and credential counts (access keys, temp
// tokens, connection tokens, SSH keys, passkeys, access tokens, MFA). No
// credential value is ever read into the answer.
func registerSecurityOverview(r *reg.Registry, c *repository.Client) {
	type overviewArgs struct{}
	reg.Add(r, &mcp.Tool{
		Name: "jms_security_overview",
		Description: "Personal security credential overview (JumpServer 5.3.0+): the caller's login/asset session counts, " +
			"active access keys (including unused ones), temp tokens, connection tokens, SSH keys, passkeys, access tokens " +
			"and MFA status. Caller-only metadata — it never returns another user's data or any secret value. " +
			"Requires JumpServer 5.3.0+ (on older releases the capability gate refuses before calling the endpoint).",
		OutputSchema: render.Schema[jmsms.SecurityOverview](),
	}, func(ctx context.Context, _ *mcp.CallToolRequest, _ overviewArgs) (*mcp.CallToolResult, any, error) {
		if err := requireCapability(ctx, c, jmsapi.CapSecurityOverview); err != nil {
			return render.Failf("%v", err)
		}
		var raw map[string]any
		if err := c.GetQuery(ctx, jmsapi.ResSecurityOverview, nil, &raw); err != nil {
			return render.Err(err)
		}
		res := &jmsms.SecurityOverview{GeneratedAt: jmsapi.FieldStr(raw["generated_at"])}
		if v := nestedMap(raw, "login_sessions"); v != nil {
			res.LoginSessions = &jmsms.LoginSessionSummary{
				Count:   jmsapi.FieldInt32(v["count"]),
				Current: jmsapi.FieldInt32(v["current"]),
				Other:   jmsapi.FieldInt32(v["other"]),
			}
		}
		if v := nestedMap(raw, "asset_sessions"); v != nil {
			res.AssetSessions = &jmsms.CountSummary{Count: jmsapi.FieldInt32(v["count"])}
		}
		if v := nestedMap(raw, "access_keys"); v != nil {
			res.AccessKeys = &jmsms.AccessKeySummary{
				Count:       jmsapi.FieldInt32(v["count"]),
				UnusedCount: jmsapi.FieldInt32(v["unused_count"]),
				UnusedDays:  jmsapi.FieldInt32(v["unused_days"]),
			}
		}
		if v := nestedMap(raw, "temp_tokens"); v != nil {
			res.TempTokens = &jmsms.TempTokenSummary{
				Count:      jmsapi.FieldInt32(v["count"]),
				NextExpiry: jmsapi.FieldStr(v["next_expiry"]),
				Enabled:    jmsapi.FieldBool(v["enabled"]),
			}
		}
		if v := nestedMap(raw, "connection_tokens"); v != nil {
			res.ConnectionTokens = &jmsms.CountSummary{Count: jmsapi.FieldInt32(v["count"])}
		}
		if v := nestedMap(raw, "ssh_keys"); v != nil {
			res.SSHKeys = &jmsms.CountSummary{Count: jmsapi.FieldInt32(v["count"])}
		}
		if v := nestedMap(raw, "passkeys"); v != nil {
			res.Passkeys = &jmsms.PasskeySummary{
				Count:   jmsapi.FieldInt32(v["count"]),
				Enabled: jmsapi.FieldBool(v["enabled"]),
			}
		}
		if v := nestedMap(raw, "access_tokens"); v != nil {
			res.AccessTokens = &jmsms.CountSummary{Count: jmsapi.FieldInt32(v["count"])}
		}
		if v := nestedMap(raw, "mfa"); v != nil {
			res.Mfa = &jmsms.MFASummary{
				Enabled:    jmsapi.FieldBool(v["enabled"]),
				Configured: jmsapi.FieldBool(v["configured"]),
			}
		}
		return render.Text(res)
	})
}

// registerUserCredentials lists the 5.3 user credential overview
// (/audits/user-credentials/, rbac.view_usercredential): per-user counts of
// SSH keys, access keys and passkeys plus whether a private token exists.
// It is a read model for credential hygiene reviews; it never returns a
// credential value.
func registerUserCredentials(r *reg.Registry, c *repository.Client) {
	type userCredsArgs struct {
		Search        string `json:"search,omitempty" jsonschema:"substring match on user name, username or id"`
		IsActive      *bool  `json:"is_active,omitempty" jsonschema:"only active (true) or inactive (false) users"`
		TokenlessOnly bool   `json:"tokenless_only,omitempty" jsonschema:"only users with no private token (private_token=false)"`
		Limit         int    `json:"limit,omitempty" jsonschema:"max rows (default 30)"`
	}
	reg.Add(r, &mcp.Tool{
		Name: "jms_user_credentials",
		Description: "List users' credential overview (JumpServer 5.3.0+): enabled/total SSH keys, access keys and passkeys " +
			"plus whether each user has a private token. Requires rbac.view_usercredential. Use it for credential hygiene " +
			"(who lacks a token, who has stale keys); it returns counts only, never credential values. " +
			"Requires JumpServer 5.3.0+ (older releases are refused by the capability gate).",
		OutputSchema: render.Schema[render.ListOf[jmsms.UserCredentialOverview]](),
	}, func(ctx context.Context, _ *mcp.CallToolRequest, args userCredsArgs) (*mcp.CallToolResult, any, error) {
		if err := requireCapability(ctx, c, jmsapi.CapUserCredentials); err != nil {
			return render.Failf("%v", err)
		}
		rows, serverTotal, err := c.ListCounted(ctx, jmsapi.ResUserCredentials, nil)
		if err != nil {
			return render.Err(err)
		}
		q := strings.ToLower(strings.TrimSpace(args.Search))
		countOf := func(m map[string]any, key string) *jmsms.CredentialCount {
			v := nestedMap(m, key)
			if v == nil {
				return nil
			}
			return &jmsms.CredentialCount{
				Enabled: jmsapi.FieldInt32(v["enabled"]),
				Total:   jmsapi.FieldInt32(v["total"]),
			}
		}
		res := render.ListSpec[map[string]any, jmsms.UserCredentialOverview]{
			Rows: rows,
			Keep: func(s map[string]any) bool {
				// A filter asks a question about the row; a missing field
				// cannot answer it, so the row is excluded rather than kept
				// by accident (an unknown active state should not pass
				// is_active=true, and a missing private_token field must not
				// pass tokenless_only).
				if args.IsActive != nil {
					v := jmsapi.FieldBool(s["is_active"])
					if v == nil || *v != *args.IsActive {
						return false
					}
				}
				if args.TokenlessOnly {
					v := jmsapi.FieldBool(s["private_token"])
					if v == nil || *v {
						return false
					}
				}
				if q != "" {
					blob := strings.ToLower(jmsapi.Str(s["id"]) + " " + jmsapi.Str(s["name"]) + " " + jmsapi.Str(s["username"]))
					if !strings.Contains(blob, q) {
						return false
					}
				}
				return true
			},
			Map: func(s map[string]any) jmsms.UserCredentialOverview {
				return jmsms.UserCredentialOverview{
					ID:           jmsapi.Str(s["id"]),
					Name:         jmsapi.FieldStr(s["name"]),
					Username:     jmsapi.FieldStr(s["username"]),
					IsActive:     jmsapi.FieldBool(s["is_active"]),
					SSHKeys:      countOf(s, "ssh_keys"),
					AccessKeys:   countOf(s, "access_keys"),
					Passkeys:     countOf(s, "passkeys"),
					PrivateToken: jmsapi.FieldBool(s["private_token"]),
				}
			},
			Less: func(a, b jmsms.UserCredentialOverview) bool {
				if a.GetUsername() != b.GetUsername() {
					return a.GetUsername() < b.GetUsername()
				}
				return a.ID < b.ID
			},
			Limit: args.Limit,
			Def:   30,
			Max:   100,
		}.Build()
		notes := []string{}
		if res.Truncated {
			notes = append(notes, "showing "+jmsapi.Str(res.Count)+" of "+jmsapi.Str(res.Total)+" matching users")
		}
		if serverTotal > len(rows) {
			notes = append(notes, "only "+jmsapi.Str(len(rows))+" of the "+jmsapi.Str(serverTotal)+
				" user rows the bastion holds were read; older/newer rows may exist and are NOT in this answer")
		}
		res.Note = strings.Join(notes, "; ")
		return render.Text(res)
	})
}
