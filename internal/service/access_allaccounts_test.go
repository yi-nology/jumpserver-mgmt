package service

import (
	"strings"
	"testing"
)

// #48: a permission that grants @ALL still lets nobody in when the asset has
// no accounts at all — the old hard-coded Usable:true made jms_asset_audit
// report such an asset as permissions=ok.
func TestJudgeGrantAllAccountsOnAnAssetWithNoAccounts(t *testing.T) {
	g := JudgeGrant([]string{AllAccounts}, nil)
	if g.Usable {
		t.Fatal("#48: a grant of @ALL was judged usable on an asset with no accounts: nobody can log in")
	}
	if len(g.Accounts) != 0 {
		t.Errorf("#48: usable accounts = %v, want none", g.Accounts)
	}
	if !strings.Contains(g.Note, "@ALL") || !strings.Contains(g.Note, "no accounts") {
		t.Errorf("#48: note = %q, want it to say @ALL grants nothing on an asset with no accounts", g.Note)
	}
}
