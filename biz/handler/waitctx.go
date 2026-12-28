package handler

import (
	"context"
	"time"
)

// waitCtx waits for d, or until ctx is done, whichever comes first. It
// reports true when the wait ran its course and false when the caller's
// context ended first.
//
// It replaces the bare time.Sleep in the poll loops of the long-running tools
// (jms_connectivity_check, jms_job_run): a bare sleep ignores cancellation,
// so an MCP client that went away left the handler sleeping and polling the
// bastion to the end of its budget — and a bare sleep never woke early when
// the remaining budget was shorter than the poll interval (#50).
func waitCtx(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
