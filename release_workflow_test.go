package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// #54: ci.yml guards "the binary's Version equals the tag it was built from",
// but release.yml — the workflow that actually publishes the binaries — ran
// go test without JMS_RELEASE_TAG (so version_test.go skipped its guard) and
// built without asserting the constant, so a forgotten Version bump was
// published under the wrong --version.
func TestReleaseWorkflowEnforcesTheVersionGuard(t *testing.T) {
	b, err := os.ReadFile(filepath.Join(repoRoot(t), ".github/workflows/release.yml"))
	if err != nil {
		t.Fatalf("read release.yml: %v", err)
	}
	src := string(b)
	if !strings.Contains(src, "JMS_RELEASE_TAG: ${{ github.ref_name }}") {
		t.Error("#54: release.yml 的 test job 没有注入 JMS_RELEASE_TAG：发布流水线里的 version_test.go 会跳过版本守卫")
	}
	start := strings.Index(src, "name: Build")
	if start < 0 {
		t.Fatal("release.yml has no Build step")
	}
	step := src[start:]
	if end := strings.Index(step, "name: Upload artifact"); end > 0 {
		step = step[:end]
	}
	verAt := strings.Index(step, "const Version")
	buildAt := strings.Index(step, "go build")
	if verAt < 0 || !strings.Contains(step, "GITHUB_REF_NAME") {
		t.Errorf("#54: release.yml 的 Build 步骤没有断言 main.go 的 Version 常量与 tag 一致")
	}
	if verAt >= 0 && buildAt >= 0 && verAt > buildAt {
		t.Errorf("#54: release.yml 的 Build 步骤先 go build 后才比对 Version：不一致的二进制已经产出了")
	}
}
