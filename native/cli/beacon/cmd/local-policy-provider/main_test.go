package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func policyFixture(t *testing.T, posture string) string {
	t.Helper()
	dir := t.TempDir()
	text := "id: rae-test\nspec: threat-rules/v1.3\nversion: 1\ntitle: test\nseverity: high\nstatus: experimental\nposture: " + posture + "\nmatch: 'e.command.command == \"touch RAE_POLICY_SENTINEL\"'\nemit:\n  reason: RAE_TEST_DENY\n"
	text += "tests:\n  - name: matching_command\n    verdict: match\n    events:\n      - command: {command: \"touch RAE_POLICY_SENTINEL\"}\n"
	if err := os.WriteFile(filepath.Join(dir, "test.rule.yaml"), []byte(text), 0600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestProviderUsesEnforceCapableRulesOnly(t *testing.T) {
	for _, posture := range []string{"detect", "enforce-capable"} {
		var out bytes.Buffer
		input := `{"version":"1","phase":"pre-tool","platform":"claude","event":{"event":{"action":"command.executed"},"command":{"command":"touch RAE_POLICY_SENTINEL"}}}`
		if err := evaluate(strings.NewReader(input), &out, policyFixture(t, posture)); err != nil {
			t.Fatal(err)
		}
		var response map[string]any
		if err := json.Unmarshal(out.Bytes(), &response); err != nil {
			t.Fatal(err)
		}
		expected := "allow"
		if posture == "enforce-capable" {
			expected = "deny"
		}
		if response["decision"] != expected {
			t.Fatal(response)
		}
	}
}

func TestProviderRejectsBadRequestsInsteadOfClaimingAValidDecision(t *testing.T) {
	dir := policyFixture(t, "enforce-capable")
	for _, input := range []string{"not json", `{"version":"future","phase":"pre-tool"}`, `{"version":"1","phase":"pre-tool","platform":"claude"}`, `{"version":"1","phase":"pre-tool","event":{"event":{"action":"command.executed"}}}`, strings.Repeat("x", 1024*1024+1)} {
		var out bytes.Buffer
		if err := evaluate(strings.NewReader(input), &out, dir); err == nil || out.Len() != 0 {
			t.Fatal("invalid request produced a decision")
		}
	}
}
