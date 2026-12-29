package service

import (
	"strings"
	"time"
)

// PasswordNeverRotated reports whether a user's credential has NOT been
// rotated within maxAgeDays: the rotation stamp is empty (never recorded) or
// older than maxAgeDays.
//
// ⚠️ The field that says this is `date_password_last_updated`, NOT
// `need_update_password`: the latter means "the user must change their
// password at the next login" (an admin reset or policy hit), which is a
// different fact — reporting it as "never rotated" named users who had just
// rotated and missed users whose credential was stale.
//
// ⚠️ A non-empty stamp that cannot be parsed is not treated as "never
// rotated": unknown is not an accusation.
func PasswordNeverRotated(user map[string]any, now time.Time, maxAgeDays int) bool {
	raw, _ := user["date_password_last_updated"].(string)
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return true
	}
	ts, known := AuditTime(raw)
	if !known {
		return false
	}
	return now.Sub(ts) > time.Duration(maxAgeDays)*24*time.Hour
}

// MustChangePassword reports whether the bastion requires the user to change
// their password at the next login (`need_update_password`). It is a forced
// rotation flag, not evidence that the credential was never rotated.
func MustChangePassword(user map[string]any) bool {
	v, _ := user["need_update_password"].(bool)
	return v
}
