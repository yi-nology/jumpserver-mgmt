package repository

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// #52: LabelLookup collected the row's NAME (the key) into the "this key
// exists with" list, so a key with two values reported "env, env" instead of
// naming the values that exist.
func TestLabelLookupNamesTheValuesTheKeyActuallyHas(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/labels/labels/":
			// The server ignores ?value= for a key it does not have; the
			// rows below are what the key env actually has.
			_, _ = w.Write([]byte(`{"count":3,"results":[{"id":"L1","name":"env","value":"staging"},{"id":"L2","name":"env","value":"prod"},{"id":"L3","name":"env","value":"staging"}]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	c := NewBase(srv.URL, "t", nil)

	_, _, err := c.LabelLookup(context.Background(), "env", "dev")
	if err == nil {
		t.Fatal("looking up env=dev succeeded on a bastion that only has prod and staging")
	}
	msg := err.Error()
	if strings.Contains(msg, "env, env") || !strings.Contains(msg, "prod") || !strings.Contains(msg, "staging") {
		t.Errorf("#52: error = %q, want the VALUES that exist (prod, staging), not the key name repeated", msg)
	}
	if strings.Count(msg, "staging") != 1 || strings.Count(msg, "prod") != 1 {
		t.Errorf("#52: error = %q, want each value once", msg)
	}

	id, value, err := c.LabelLookup(context.Background(), "env", "prod")
	if err != nil || id != "L2" || value != "prod" {
		t.Errorf("LabelLookup(env, prod) = %q/%q/%v, want L2/prod/nil", id, value, err)
	}
}
