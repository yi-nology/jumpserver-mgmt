package handler

import "testing"

// The jms_users_list schema promises a substring match on username OR name.
// The first implementation matched only the username, so a caller searching
// by display name got an empty list while the schema said it would work.
func TestTheUserSearchMatchesTheDisplayNameToo(t *testing.T) {
	u := map[string]any{"username": "zhang.yi", "name": "Zhang Yi"}

	for _, search := range []string{"", "zhang", "ZHANG", "yi", "Zhang Yi", "g y"} {
		if !userMatchesSearch(u, search) {
			t.Errorf("search %q did not match username/name", search)
		}
	}
	for _, search := range []string{"nobody", "zhang.yi.extra"} {
		if userMatchesSearch(u, search) {
			t.Errorf("search %q matched a user it should not", search)
		}
	}
}

func TestTheUserSearchHandlesAMissingName(t *testing.T) {
	u := map[string]any{"username": "root"}
	if !userMatchesSearch(u, "root") {
		t.Error("the username did not match when name was missing")
	}
	if userMatchesSearch(u, "someone") {
		t.Error("a missing name matched a search it should not")
	}
}
