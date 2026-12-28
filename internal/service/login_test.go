package service

import (
	"testing"
	"time"
)

// #42: the live v5 login log carries status {"value": true, "label": "Success"}.
// Reading value as a string gave "true" and comparing it with "success" marked
// every successful login as failed.
func TestLoginSucceededReadsEveryStatusShape(t *testing.T) {
	cases := []struct {
		name   string
		status any
		want   bool
		known  bool
	}{
		{"live v5 success", map[string]any{"value": true, "label": "Success"}, true, true},
		{"live v5 failure", map[string]any{"value": false, "label": "Failed"}, false, true},
		{"string value", map[string]any{"value": "success", "label": "Success"}, true, true},
		{"label only", map[string]any{"label": "Failed"}, false, true},
		{"bare bool", true, true, true},
		{"bare string success", "Success", true, true},
		{"bare string failed", "Failed", false, true},
		{"absent", nil, false, false},
		{"unrecognised", map[string]any{"label": "Perhaps"}, false, false},
	}
	for _, tc := range cases {
		row := map[string]any{}
		if tc.status != nil {
			row["status"] = tc.status
		}
		got, known := LoginSucceeded(row)
		if got != tc.want || known != tc.known {
			t.Errorf("%s: LoginSucceeded = (%v, %v), want (%v, %v)", tc.name, got, known, tc.want, tc.known)
		}
	}
}

// #51: the security review only parsed one timestamp layout and only one
// status shape; an RFC 3339 timestamp failed to parse and the row escaped the
// time window, while a bare-string status was counted as a success.
func TestAuditTimeParsesTheLayoutsTheAuditRowsUse(t *testing.T) {
	cases := []struct {
		in   string
		ok   bool
		want string
	}{
		{"2026/11/01 10:00:00 +0800", true, "2026-11-01T10:00:00+08:00"},
		{"2026-11-01T10:00:00+08:00", true, "2026-11-01T10:00:00+08:00"},
		{"2026-11-01 10:00:00 +0800", true, "2026-11-01T10:00:00+08:00"},
		{"2026/11/01 10:00:00", true, ""},
		{"2026-11-01", true, ""},
		{"", false, ""},
		{"not a date", false, ""},
	}
	for _, tc := range cases {
		ts, ok := AuditTime(tc.in)
		if ok != tc.ok {
			t.Errorf("AuditTime(%q) ok=%v, want %v", tc.in, ok, tc.ok)
			continue
		}
		if ok && tc.want != "" && ts.Format(time.RFC3339) != tc.want {
			t.Errorf("AuditTime(%q) = %s, want %s", tc.in, ts.Format(time.RFC3339), tc.want)
		}
	}
}

// #44: a refusal in the login-check answer must be read as a refusal.
func TestParseLoginCheckReadsARefusal(t *testing.T) {
	denied := ParseLoginCheck(map[string]any{
		"need_review": false, "allowed": false, "action": "reject", "message": "Denied by ACL",
	})
	if !denied.Decided || denied.Allowed {
		t.Errorf("a refusal was read as %+v", denied)
	}
	if denied.Reason != "Denied by ACL" {
		t.Errorf("reason = %q, want the bastion's message", denied.Reason)
	}

	allowed := ParseLoginCheck(map[string]any{"need_review": false})
	if !allowed.Decided || !allowed.Allowed || allowed.NeedReview {
		t.Errorf("need_review=false was read as %+v", allowed)
	}

	review := ParseLoginCheck(map[string]any{"need_review": true})
	if !review.NeedReview || review.Allowed {
		t.Errorf("need_review=true was read as %+v", review)
	}

	unknown := ParseLoginCheck(map[string]any{})
	if unknown.Decided {
		t.Errorf("an empty answer was read as a decision: %+v", unknown)
	}
}
