package handler

// query_wait_test.go pins the rest of #50: the poll loops of
// jms_connectivity_check and jms_job_run must honour ctx, compare only the
// TARGETED assets' states, and report the time actually waited. The poll
// intervals are shortened through the package variables the loops read, so
// the guards run in milliseconds instead of minutes.

import (
	"context"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/yi-nology/jumpserver-kit/pkg/reg"
	"github.com/yi-nology/jumpserver-kit/pkg/testsupport"
	"github.com/yi-nology/jumpserver-mgmt/internal/repository"
)

func TestWaitCtxHonoursCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	start := time.Now()
	if waitCtx(ctx, 5*time.Second) {
		t.Fatal("waitCtx reported a finished wait on a cancelled context")
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Errorf("waitCtx blocked %v on a cancelled context, want an immediate return", elapsed)
	}
	if !waitCtx(context.Background(), time.Millisecond) {
		t.Fatal("waitCtx reported a cancelled wait on a live context")
	}
	if !waitCtx(context.Background(), 0) {
		t.Error("waitCtx(0) should return immediately on a live context")
	}
}

// #50: the loop compared EVERY asset's connectivity state, so another asset
// flipping kept it waiting out the whole budget — and it reported the
// requested wait as WaitedSeconds rather than the time actually waited.
func TestConnectivityCheckSettlesOnTheTargetedAssetsAndReportsTheActualWait(t *testing.T) {
	old := connectivityPollEvery
	connectivityPollEvery = 5 * time.Millisecond
	t.Cleanup(func() { connectivityPollEvery = old })

	f := &connFake{flip: true}
	cs := qlSession(t, f.handler(), func(r *reg.Registry, c *repository.Client) { RegisterOpsTools(r, c) })
	start := time.Now()
	out := testsupport.CallToolJSON(t, cs, "jms_connectivity_check",
		map[string]any{"assets": []string{"box1"}, "wait": 10})
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Errorf("#50: took %v: another asset's connectivity flip kept the loop from settling", elapsed)
	}
	if got, _ := out["waited_seconds"].(float64); got >= 10 {
		t.Errorf("#50: waited_seconds = %v, want the ACTUAL wait (the states settled in milliseconds), not the requested 10s", out["waited_seconds"])
	}
	// The report is about the targeted asset only.
	if ok, _ := out["ok"].([]any); len(ok) != 1 {
		t.Errorf("#50: ok = %v, want the one targeted asset", out["ok"])
	}
}

// #50: the connectivity wait loop ignored ctx: after the client cancelled,
// it kept polling the bastion until the budget ran out.
func TestConnectivityCheckStopsPollingWhenTheCallIsCancelled(t *testing.T) {
	old := connectivityPollEvery
	connectivityPollEvery = 10 * time.Millisecond
	t.Cleanup(func() { connectivityPollEvery = old })

	f := &connFake{}
	cs := qlSession(t, f.handler(), func(r *reg.Registry, c *repository.Client) { RegisterOpsTools(r, c) })
	ctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer cancel()
	_, _ = cs.CallTool(ctx, &mcp.CallToolParams{
		Name:      "jms_connectivity_check",
		Arguments: map[string]any{"assets": []string{"box1"}, "wait": 30},
	})
	cancelledAt := time.Now()
	time.Sleep(400 * time.Millisecond)

	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.polls) == 0 {
		t.Fatal("the tool never polled the asset list")
	}
	for _, at := range f.polls {
		if at.After(cancelledAt.Add(200 * time.Millisecond)) {
			t.Errorf("#50: polled the bastion %v after the call was cancelled: the wait loop ignored ctx", at.Sub(cancelledAt))
		}
	}
}

// #50: same rule for jms_job_run's wait loop.
func TestJobRunStopsPollingWhenTheCallIsCancelled(t *testing.T) {
	old := jobPollEvery
	jobPollEvery = 10 * time.Millisecond
	t.Cleanup(func() { jobPollEvery = old })

	f := &jobFake{}
	cs := qlSession(t, f.handler(), func(r *reg.Registry, c *repository.Client) { RegisterJobTools(r, c) })
	ctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer cancel()
	_, _ = cs.CallTool(ctx, &mcp.CallToolParams{
		Name: "jms_job_run",
		Arguments: map[string]any{
			"assets": []string{"box1"}, "command": "echo x", "wait": 30, "confirm": true,
		},
	})
	cancelledAt := time.Now()
	time.Sleep(400 * time.Millisecond)

	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.polls) == 0 {
		t.Fatal("the job status was never polled")
	}
	for _, at := range f.polls {
		if at.After(cancelledAt.Add(200 * time.Millisecond)) {
			t.Errorf("#50: polled the job %v after the call was cancelled: the wait loop ignored ctx", at.Sub(cancelledAt))
		}
	}
}
