// Part of the management plane's repository over the JumpServer API.
//
// The transport and the parsing of the two response shapes v5 mixes live in
// jms-kit/pkg/jmsapi; what is here is the questions the tools ask and the
// resources they get back.
package repository

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/yi-nology/jumpserver-kit/pkg/jmsapi"
)

// ResolveNodePaths turns node paths into node ids.
//
// ⚠️ Two passes per path: an EXACT path match first, then a suffix match
// only when no node carries the exact path. The old single pass folded
// "exact" and "suffix" into one condition and stopped at the first hit, so
// a suffix hit listed earlier won over the exact node (/DEV/prod/app stole
// /prod/app) — and the answer is used by write paths, so the wrong node
// was silently targeted.
//
// ⚠️ A suffix match with more than one candidate is refused with the
// candidates named: "prod" matching several .../prod nodes has no single
// right answer, and picking the first row made the target depend on the
// API's row order.
func (c *Client) ResolveNodePaths(ctx context.Context, paths []string) ([]string, error) {
	if len(paths) == 0 {
		return nil, nil
	}
	rows, err := c.List(ctx, jmsapi.ResNodes)
	if err != nil {
		return nil, err
	}
	nodes := make([]nodeRow, 0, len(rows))
	for _, n := range rows {
		full := normalizeNodePath(jmsapi.Str(n["full_value"]))
		id := jmsapi.Str(n["id"])
		if full == "" || id == "" {
			continue
		}
		nodes = append(nodes, nodeRow{id: id, full: full})
	}
	var ids []string
	for _, want := range paths {
		norm := normalizeNodePath(want)
		if norm == "" {
			return nil, fmt.Errorf("no such node: %s", want)
		}
		// Pass 1: exact path (case-insensitive, normalised).
		exact := make([]nodeRow, 0, 1)
		for _, n := range nodes {
			if strings.EqualFold(n.full, norm) {
				exact = append(exact, n)
			}
		}
		if len(exact) == 1 {
			ids = append(ids, exact[0].id)
			continue
		}
		if len(exact) > 1 {
			return nil, ambiguousNodeErr(want, exact)
		}
		// Pass 2: suffix of the full path, only when no exact node exists.
		suffix := make([]nodeRow, 0, 1)
		wantLower := strings.ToLower(norm)
		for _, n := range nodes {
			if strings.HasSuffix(strings.ToLower(n.full), wantLower) {
				suffix = append(suffix, n)
			}
		}
		if len(suffix) == 1 {
			ids = append(ids, suffix[0].id)
			continue
		}
		if len(suffix) > 1 {
			return nil, ambiguousNodeErr(want, suffix)
		}
		return nil, fmt.Errorf("no such node: %s", want)
	}
	return ids, nil
}

// nodeRow is a node path with its id, as the resolver compares them.
type nodeRow struct {
	id   string
	full string
}

// normalizeNodePath canonicalises a node path for comparison: one leading
// slash, no trailing slash, forward slashes only.
func normalizeNodePath(p string) string {
	p = strings.TrimSpace(p)
	p = strings.ReplaceAll(p, "\\", "/")
	if p == "" {
		return ""
	}
	return "/" + strings.Trim(p, "/")
}

func ambiguousNodeErr(want string, candidates []nodeRow) error {
	names := make([]string, 0, len(candidates))
	for _, n := range candidates {
		names = append(names, fmt.Sprintf("%s (id %s)", n.full, n.id))
	}
	slices.Sort(names)
	return fmt.Errorf("ambiguous node path %s: matches %d nodes: %s", want, len(candidates), strings.Join(names, ", "))
}

type NodeTree struct {
	ByID  map[string]map[string]any
	ByKey map[string]map[string]any
	Order []string
}

func (c *Client) LoadNodeTree(ctx context.Context) (*NodeTree, error) {
	rows, err := c.List(ctx, jmsapi.ResNodes)
	if err != nil {
		return nil, err
	}
	t := &NodeTree{
		ByID:  map[string]map[string]any{},
		ByKey: map[string]map[string]any{},
	}
	for _, n := range rows {
		id := jmsapi.Str(n["id"])
		t.ByID[id] = n
		t.ByKey[jmsapi.Str(n["key"])] = n
		t.Order = append(t.Order, id)
	}
	return t, nil
}

func (c *Client) AssetsUnderNode(ctx context.Context, nodeID string) ([]map[string]any, error) {
	// The gateway shape, not a path built here: listing speaks resources
	// even in this layer — raw paths are for endpoints with no gateway shape.
	return c.ListSub(ctx, jmsapi.ResNodes, nodeID, "assets")
}

// Descendants lists the node itself and everything filed below it.
//
// A nil tree is an empty tree, not a panic: the tree is loaded from the API,
// and a caller that could not load it still has to be able to ask the
// question.
func (t *NodeTree) Descendants(nodeID string) []string {
	if t == nil {
		return []string{nodeID}
	}
	n, ok := t.ByID[nodeID]
	if !ok {
		return []string{nodeID}
	}
	key := jmsapi.Str(n["key"])
	out := []string{nodeID}
	for id, other := range t.ByID {
		ok := jmsapi.Str(other["key"])
		if ok != key && strings.HasPrefix(ok, key+":") {
			out = append(out, id)
		}
	}
	slices.Sort(out)
	return out
}
