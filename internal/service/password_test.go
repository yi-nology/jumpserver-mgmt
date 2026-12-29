package service

import (
	"testing"
	"time"
)

func TestPasswordNeverRotatedReadsTheRotationStamp(t *testing.T) {
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	cases := []struct {
		name string
		user map[string]any
		days int
		want bool
	}{
		{"empty rotation stamp means never rotated", map[string]any{"date_password_last_updated": ""}, 30, true},
		{"missing rotation stamp means never rotated", map[string]any{}, 30, true},
		{"rotation inside the window is not flagged", map[string]any{"date_password_last_updated": "2026-12-20T10:00:00Z"}, 30, false},
		{"rotation older than the window is flagged", map[string]any{"date_password_last_updated": "2026-11-01T10:00:00Z"}, 30, true},
		{"exactly maxAgeDays old is not older than the window", map[string]any{"date_password_last_updated": "2026-11-29T12:00:00Z"}, 30, false},
		{"need_update_password alone does not mean never rotated", map[string]any{
			"date_password_last_updated": "2026-12-28T10:00:00Z", "need_update_password": true,
		}, 30, false},
		{"unparseable rotation stamp is not accused", map[string]any{"date_password_last_updated": "not-a-date"}, 30, false},
		{"bastion slash stamp with zone is parsed", map[string]any{"date_password_last_updated": "2026/11/01 10:00:00 +0800"}, 30, true},
		{"threshold follows the supplied window", map[string]any{"date_password_last_updated": "2026-12-20T10:00:00Z"}, 7, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := PasswordNeverRotated(c.user, now, c.days); got != c.want {
				t.Errorf("PasswordNeverRotated(%v, %d) = %v, want %v", c.user, c.days, got, c.want)
			}
		})
	}
}

func TestMustChangePasswordReadsTheForcedRotationFlag(t *testing.T) {
	cases := []struct {
		name string
		user map[string]any
		want bool
	}{
		{"flag true", map[string]any{"need_update_password": true}, true},
		{"flag false", map[string]any{"need_update_password": false}, false},
		{"flag missing", map[string]any{}, false},
		{"flag wrong type", map[string]any{"need_update_password": "true"}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := MustChangePassword(c.user); got != c.want {
				t.Errorf("MustChangePassword(%v) = %v, want %v", c.user, got, c.want)
			}
		})
	}
}
