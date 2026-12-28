package service

// The command-filter rules.
//
// jms_command_guard answers one question: "would the bastion refuse this
// command?" A false negative here is not a wrong sentence — it is a
// destructive command that runs.
//
// The matching rules are the bastion's own:
//
//   - a command group of type "command" matches a line when that line
//     appears as a standalone word anywhere in the input: "rm" matches
//     "rm -rf" and "sudo rm", but not "rmdir";
//   - a group of type "regex" matches when the pattern is found in the
//     input;
//   - the group's ignore_case flag decides whether the comparison folds
//     case.
//
// A filter applies when its scope covers the caller: an empty users or
// assets list means "everyone" / "every asset", a non-empty one means
// exactly those.
//
// These are pure functions over the API's shapes, so they can be exercised
// without a bastion — which matters, because the interesting cases (a group
// that must NOT match "rmdir", a filter scoped to one user) are exactly the
// ones a live bastion rarely contains.

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/yi-nology/jumpserver-kit/pkg/jmsapi"
)

// MatchCommandGroup reports whether a command group matches an input line.
//
// It returns the line that matched, so the answer can name it ("rm -rf was
// matched by the rule 'rm'") instead of only saying yes.
//
// A regex line that cannot be compiled is skipped here. Callers that must not
// report a false negative use MatchCommandGroupDetailed, which NAMES those
// lines as unverifiable instead of silently treating them as non-matches.
func MatchCommandGroup(input string, group map[string]any) (string, bool) {
	line, matched, _ := MatchCommandGroupDetailed(input, group)
	return line, matched
}

// MatchCommandGroupDetailed reports whether a command group matches an input
// line, and names any regex line that could not be compiled.
//
// Three things the bastion's own rules decide, and this function mirrors:
//
//   - ignore_case decides the comparison for REGEX groups too (not only for
//     command-word groups): with it set, the pattern is compiled with (?i);
//   - a regex line is evaluated by Python's re on the bastion, which accepts
//     syntax Go's RE2 rejects (lookahead, backreferences, ...). A pattern Go
//     cannot compile may therefore still match on the bastion, so it is
//     returned in unverifiable — the caller must say "cannot verify" rather
//     than "not matched" (#37);
//   - a command-word group matches when the word appears in the input (a
//     path's last segment counts, and a backslash-escaped word is the word).
func MatchCommandGroupDetailed(input string, group map[string]any) (line string, matched bool, unverifiable []string) {
	content := jmsapi.Str(group["content"])
	if strings.TrimSpace(content) == "" {
		return "", false, nil
	}
	ignoreCase, _ := group["ignore_case"].(bool)
	typ := jmsapi.Label(group, "type")
	if typ == "" {
		typ = "command"
	}
	for _, raw := range strings.Split(content, "\n") {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if typ == "regex" {
			pattern := raw
			if ignoreCase {
				pattern = "(?i)" + pattern
			}
			re, err := regexp.Compile(pattern)
			if err != nil {
				// Not a non-match: Go cannot evaluate this pattern, and the
				// bastion's Python re may. Report it as unverifiable.
				unverifiable = append(unverifiable, raw)
				continue
			}
			if re.MatchString(input) {
				return raw, true, unverifiable
			}
			continue
		}
		if CommandWordMatches(input, raw, ignoreCase) {
			return raw, true, unverifiable
		}
	}
	return "", false, unverifiable
}

// CommandWordMatches reports whether a command appears in the input as a
// standalone word.
//
// A path's last segment counts: "/bin/rm" is the word "rm". Without that, a
// group listing "/bin/rm" would never match a command line that calls it by
// its full path — and the filter would silently not apply.
func CommandWordMatches(input, command string, ignoreCase bool) bool {
	norm := func(s string) string {
		if ignoreCase {
			return strings.ToLower(s)
		}
		return s
	}
	want := norm(command)
	for _, tok := range SplitCommandWords(input) {
		t := norm(tok)
		if t == want {
			return true
		}
		if i := strings.LastIndex(t, "/"); i >= 0 && i+1 < len(t) && t[i+1:] == want {
			return true
		}
	}
	return false
}

// FilterApplies reports whether a command filter covers the given caller.
//
// The scope lists work like the bastion's: an empty list means "everyone",
// a non-empty one means exactly those. A scope that does not cover the
// caller means the filter does not apply to them — and the caller needs to
// know that, because the filter's action (reject) only fires for the scope
// it names.
//
// The returned string describes the scope, for the answer to say what was
// checked.
func FilterApplies(detail map[string]any, userID, assetID, account string) (string, bool) {
	users := EnvelopeIDs(detail["users"])
	if len(users) > 0 {
		if userID == "" || !contains(users, userID) {
			return "", false
		}
	}
	assets := EnvelopeIDs(detail["assets"])
	if len(assets) > 0 {
		if assetID == "" || !contains(assets, assetID) {
			return "", false
		}
	}
	accounts := StringIDs(detail["accounts"])
	if len(accounts) > 0 {
		if account == "" || !contains(accounts, account) {
			return "", false
		}
	}
	return fmt.Sprintf("users=%d assets=%d accounts=%d", len(users), len(assets), len(accounts)), true
}

// SplitCommandWords splits a command line into the words a filter can match
// against.
//
// Shell metacharacters are separators: a filter that lists "rm" must match
// "sudo rm" and "rm; whoami", and must not match "rmdir".
//
// A backslash separates too, so an escaped command word ("\\rm -rf /") is the
// word "rm" — the bastion strips the escape and runs rm, so a guard that
// read "\\rm" as one unknown word reported "not filtered" (#37). A colon is
// a separator for the same reason (it is a word boundary in shell syntax).
func SplitCommandWords(input string) []string {
	return strings.FieldsFunc(input, func(r rune) bool {
		switch r {
		case ' ', '\t', '\n', '\r', ';', '&', '|', '<', '>', '(', ')', '{', '}', '[', ']', '\'', '"', '`', '=', ',', '!', '?', '*', '#', '~', '\\', ':':
			return true
		}
		return false
	})
}

// EnvelopeIDs reads an id list that the API may return either as a bare list
// or wrapped in an {ids: [...]} envelope.
func EnvelopeIDs(v any) []string {
	switch t := v.(type) {
	case map[string]any:
		return StringIDs(t["ids"])
	case []any:
		return StringIDs(t)
	}
	return nil
}

// StringIDs reads a list of ids that may hold plain strings or objects.
func StringIDs(v any) []string {
	out := []string{}
	add := func(x any) {
		switch t := x.(type) {
		case string:
			if t != "" {
				out = append(out, t)
			}
		case map[string]any:
			if id, ok := t["id"].(string); ok && id != "" {
				out = append(out, id)
			}
		}
	}
	switch t := v.(type) {
	case []any:
		for _, x := range t {
			add(x)
		}
	case []string:
		out = append(out, t...)
	case string:
		if t != "" {
			out = append(out, t)
		}
	}
	return out
}

// contains reports whether the list holds the value.
//
// It is slices.Contains: the oekit family has one "is this in the list"
// primitive, and a second one here would be a second one to keep in step.
func contains(list []string, want string) bool {
	return slices.Contains(list, want)
}
