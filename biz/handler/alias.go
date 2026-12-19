package handler

import "fmt"

// resolveAlias accepts one logical parameter under two spellings while the
// catalogue converges on a single name: asset for every single-asset tool,
// session_id for every session tool, and secret for asset-account credentials.
//
// Either spelling works on its own; passing both with different values is
// refused rather than silently picking one (silently dropping one side of a
// credential or asset reference is how the wrong thing gets changed).
func resolveAlias(canonical, canonicalVal, alias, aliasVal string) (string, error) {
	if canonicalVal != "" && aliasVal != "" && canonicalVal != aliasVal {
		return "", fmt.Errorf("pass either %s or %s, not both with different values", canonical, alias)
	}
	if canonicalVal != "" {
		return canonicalVal, nil
	}
	return aliasVal, nil
}
