// Part of the management plane's repository over the JumpServer API.
//
// The transport and the parsing of the two response shapes v5 mixes live in
// jms-kit/pkg/jmsapi; what is here is the questions the tools ask and the
// resources they get back.
package repository

import (
	"context"
	"fmt"
	"github.com/oekit/pkg/slicex"
	"strings"

	"github.com/yi-nology/jumpserver-kit/pkg/jmsapi"
)

func (c *Client) UserIDByName(ctx context.Context, username string) (string, error) {
	rows, err := c.List(ctx, jmsapi.ResUsers)
	if err != nil {
		return "", err
	}
	for _, u := range rows {
		if strings.EqualFold(jmsapi.Str(u["username"]), username) {
			return jmsapi.Str(u["id"]), nil
		}
	}
	names := slicex.Map(rows, func(u map[string]any) string {
		return jmsapi.Str(u["username"])
	})
	return "", fmt.Errorf("no such user: %s (have: %s)", username, strings.Join(names, ", "))
}

// AccessSourcesError reports per-object reads that left the attribution
// incomplete. AccessSources still returns the part it could determine; the
// error exists so the caller surfaces "unknown" instead of folding a failed
// read into "no grant" and answering a false negative for an access review.
type AccessSourcesError struct {
	// Failures lists the individual reads that failed, each naming its object.
	Failures []string
}

// Error implements error.
func (e *AccessSourcesError) Error() string {
	return fmt.Sprintf("could not determine %d grant-source read(s): %s",
		len(e.Failures), strings.Join(e.Failures, "; "))
}

// AccessSources maps each asset a user can reach to the permissions that
// grant it. Per-object failures (a permission detail, a group detail, a
// permission's effective assets) are collected into *AccessSourcesError while
// the successfully resolved part is still returned — an access review must be
// able to tell UNKNOWN from "no grant".
func (c *Client) AccessSources(ctx context.Context, UserID string) (map[string][]string, error) {
	perms, err := c.List(ctx, jmsapi.ResPermissions)
	if err != nil {
		return nil, err
	}
	// 部署没有用户组 ⇒ 组授权不可能存在 ⇒ 整段 group 检查短路（一次组列表
	// 请求换掉逐权限×2 的详情拉取；无组部署上全部省掉——issue #8）。组列表
	// 拉不到时不短路（未知 ≠ 没有，落到逐权限详情把组授权问出来）。
	groups, gerr := c.List(ctx, jmsapi.ResGroups)
	checkGroups := gerr != nil || len(groups) > 0
	out := map[string][]string{}
	var failures []string
	for _, p := range perms {
		label := jmsapi.Str(p["name"])
		if label == "" {
			label = jmsapi.Str(p["id"])
		}
		var detail map[string]any
		if err := c.Do(ctx, "GET", string(jmsapi.ResPermissions)+jmsapi.Str(p["id"])+"/", nil, nil, &detail); err != nil {
			failures = append(failures, fmt.Sprintf("permission %s: %v", label, err))
			continue
		}
		// Does this permission hold the user, directly or through a group?
		holds := false
		for _, u := range jmsapi.AsSlice(detail["users"]) {
			if m, ok := u.(map[string]any); ok && jmsapi.Str(m["id"]) == UserID {
				holds = true
			}
		}
		if !holds && checkGroups {
			for _, g := range jmsapi.AsSlice(detail["user_groups"]) {
				gm, ok := g.(map[string]any)
				if !ok {
					continue
				}
				// The group's DETAIL carries its members — as bare ids
				// (PrimaryKeyRelatedField) on the versions in the field.
				// Listing "/users/groups/<id>/" instead hit the DETAIL
				// route with a LIST reader, which ShapeError'd and made
				// every group-held permission silently invisible.
				var gdetail map[string]any
				if err := c.Do(ctx, "GET", string(jmsapi.ResGroups)+jmsapi.Str(gm["id"])+"/", nil, nil, &gdetail); err != nil {
					failures = append(failures, fmt.Sprintf("user group %s: %v", jmsapi.Str(gm["id"]), err))
					continue
				}
				for _, u := range jmsapi.AsSlice(gdetail["users"]) {
					if jmsapi.Str(u) == UserID {
						holds = true
						break
					}
					if m, ok := u.(map[string]any); ok && jmsapi.Str(m["id"]) == UserID {
						holds = true
						break
					}
				}
			}
		}
		if !holds {
			continue
		}
		name := jmsapi.Str(detail["name"])
		if name == "" {
			name = label
		}
		effective, err := c.EffectiveAssets(ctx, detail)
		if err != nil {
			failures = append(failures, fmt.Sprintf("effective assets of permission %s: %v", name, err))
			continue
		}
		for _, a := range effective {
			key := jmsapi.Str(a["name"])
			out[key] = append(out[key], name)
		}
	}
	if len(failures) > 0 {
		return out, &AccessSourcesError{Failures: failures}
	}
	return out, nil
}

func (c *Client) UserID(ctx context.Context, username string) (string, error) {
	rows, err := c.List(ctx, jmsapi.ResUsers)
	if err != nil {
		return "", err
	}
	var names []string
	for _, m := range rows {
		u := jmsapi.Str(m["username"])
		names = append(names, u)
		if strings.EqualFold(u, username) {
			return jmsapi.Str(m["id"]), nil
		}
	}
	return "", fmt.Errorf("no user %q (have: %s)", username, strings.Join(names, ", "))
}
