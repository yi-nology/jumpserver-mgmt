package repository

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

// #41: the delegation config used to be rebuilt on every call with a nil
// identity holder, so every EnsureDelegationIdentity looked the user up again
// AND wrote c.DelegationUserID/c.DelegationOrgID without a lock while other
// goroutines read them through config(). The fix keeps ONE config with the
// shared holder: the identity is resolved once and the resolved ids are read
// through DelegationIdentity rather than raced on.
//
// The lookup count is the deterministic assertion (it fails without -race too);
// -race catches the unlocked field access the count alone would not.
func TestDelegationIdentityIsResolvedOnceAcrossGoroutines(t *testing.T) {
	var userLookups atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasPrefix(r.URL.Path, "/api/v1/users/users/"):
			userLookups.Add(1)
			_, _ = w.Write([]byte(`[{"id":"u-ai","username":"ai"}]`))
		case strings.HasPrefix(r.URL.Path, "/api/v1/orgs/orgs/"):
			_, _ = w.Write([]byte(`[{"id":"o-default","name":"DEFAULT"}]`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)

	c := NewBase(srv.URL, "t", nil)
	c.DelegationSecret = []byte("s3cret")

	// No explicit ids: the identity has to be resolved from the bastion.
	const workers = 8
	var wg sync.WaitGroup
	start := make(chan struct{})
	errs := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			if err := c.EnsureDelegationIdentity(context.Background()); err != nil {
				errs <- err
			}
			// The readers that used to race with the writer.
			_, _ = c.DelegationConfigured()
			uid, oid := c.DelegationIdentity()
			if uid != "u-ai" || oid != "o-default" {
				errs <- errIdentity{gotUser: uid, gotOrg: oid}
			}
		}()
	}
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Errorf("goroutine: %v", err)
	}
	if got := userLookups.Load(); got != 1 {
		t.Errorf("the identity lookup ran %d times, want 1 (every call rebuilt a config with a nil holder)", got)
	}
}

type errIdentity struct{ gotUser, gotOrg string }

func (e errIdentity) Error() string {
	return "resolved identity = " + e.gotUser + "/" + e.gotOrg + ", want u-ai/o-default"
}
