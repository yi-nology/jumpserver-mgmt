package repository

import "testing"

// #40: IsUUID only checked the length and the dash positions, so a
// traversal-shaped string of the right length (or any non-hex filler) passed
// as a UUID and was spliced straight into a REST path. A JumpServer id is the
// RFC 4122 hex form: digits and a-f only, dashes in exactly four places.
func TestIsUUIDRequiresHexDigits(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want bool
	}{
		{"canonical", "898d705b-c874-4fd3-b3a7-1125f2513a4e", true},
		{"uppercase hex", "898D705B-C874-4FD3-B3A7-1125F2513A4E", true},
		{"non-hex filler", "zzzzzzzz-zzzz-zzzz-zzzz-zzzzzzzzzzzz", false},
		{"traversal shaped", "/../../../users/users/foo-bar-xyz-123456", false},
		{"dots inside the id", "898d705b-c874-4fd3-b3a7-1125f2513a4/", false},
		{"dash in the wrong place", "898d705bc-874-4fd3-b3a7-1125f2513a4e", false},
		{"too short", "898d705b-c874-4fd3-b3a7-1125f2513a4", false},
		{"empty", "", false},
	}
	for _, tc := range cases {
		if got := IsUUID(tc.in); got != tc.want {
			t.Errorf("%s: IsUUID(%q) = %v, want %v", tc.name, tc.in, got, tc.want)
		}
	}
}
