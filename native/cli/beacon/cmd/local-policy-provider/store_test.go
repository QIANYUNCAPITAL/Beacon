package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPolicyGenerationCannotEscapeStoreOrFallBack(t *testing.T) {
	root := t.TempDir()
	t.Setenv("BEACON_LOCAL_POLICY_STORE", root)
	t.Setenv("BEACON_LOCAL_POLICY_RULES", "/must-not-fallback")
	for _, value := range []string{"../private", strings.Repeat("a", 130), "not-a-commit"} {
		if err := os.WriteFile(filepath.Join(root, "CURRENT"), []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := policyRulesDir(); err == nil {
			t.Fatal("accepted bad generation", value)
		}
	}
	sha := strings.Repeat("a", 40)
	rules := filepath.Join(root, "releases", sha, "rules")
	if err := os.MkdirAll(rules, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "CURRENT"), []byte(sha+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	got, err := policyRulesDir()
	if err != nil || got != rules {
		t.Fatalf("%s %v", got, err)
	}
}
