package service

// Parsing of the bastion's login-check answer
// (POST /acls/login-asset/check/).
//
// The tool asks "may this user log into this asset right now?". Reading only
// need_review turned a refusal into "no rule restricts it" whenever the
// answer carried the negative fields without need_review:true (#44):
//
//	{"need_review": false, "allowed": false, "action": "reject", "message": "Denied by ACL"}
//
// The answer is the bastion's, not ours, so this reads every field it may
// carry and reports "undecided" when none of them says yes or no.

import (
	"strings"

	"github.com/yi-nology/jumpserver-kit/pkg/jmsapi"
)

// LoginCheckOutcome is what the bastion's login-check answer says.
type LoginCheckOutcome struct {
	// Allowed is the decision; meaningful only when Decided is true.
	Allowed bool
	// Decided is false when the answer carried no field that says yes or no.
	Decided bool
	// NeedReview is true when the answer asks for a manual review.
	NeedReview bool
	// Reason is the bastion's own message, when it gave one.
	Reason string
}

// ParseLoginCheck reads the login-check answer.
//
// Precedence: an explicit refusal (allowed=false, reject=true, a refusing
// action) always wins — a refusal is never softened. Otherwise an explicit
// allowed=true or an accepting action is the decision; then the presence of
// need_review decides (true = review, false = allowed).
func ParseLoginCheck(out map[string]any) LoginCheckOutcome {
	o := LoginCheckOutcome{
		NeedReview: boolField(out["need_review"]),
		Reason:     strings.TrimSpace(jmsapi.Str(out["message"])),
	}
	denied, allowed := false, false
	if b, ok := out["allowed"].(bool); ok {
		if b {
			allowed = true
		} else {
			denied = true
		}
	}
	if b, ok := out["reject"].(bool); ok && b {
		denied = true
	}
	switch strings.ToLower(strings.TrimSpace(labelOrString(out["action"]))) {
	case "reject", "deny", "denied", "block", "blocked", "refuse", "refused":
		denied = true
	case "accept", "allow", "allowed", "approve", "notice":
		allowed = true
	case "review":
		o.NeedReview = true
	}
	switch {
	case denied:
		o.Allowed, o.Decided = false, true
	case allowed:
		o.Allowed, o.Decided = true, true
	default:
		if _, present := out["need_review"]; present {
			o.Decided = true
			o.Allowed = !o.NeedReview
		}
	}
	return o
}

func boolField(v any) bool {
	b, _ := v.(bool)
	return b
}

// labelOrString reads a field that may be a labelled object ({value, label})
// or a bare string.
func labelOrString(v any) string {
	if m, ok := v.(map[string]any); ok {
		if s := jmsapi.Str(m["value"]); s != "" {
			return s
		}
		return jmsapi.Str(m["label"])
	}
	return jmsapi.Str(v)
}
