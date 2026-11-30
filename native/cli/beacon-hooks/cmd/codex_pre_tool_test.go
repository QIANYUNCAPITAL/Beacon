package cmd

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/asymptote-labs/agent-beacon/cli/beacon-hooks/internal/policy"
)

const codexAllowResponse = `{"decision":"allow"}`

// pathDenyProvider points the seam at a script that denies a request whose JSON mentions needle and
// allows every other one, so a test can tell which file of a multi-file patch the provider saw.
func pathDenyProvider(t *testing.T, needle string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("provider script requires a POSIX shell")
	}
	script := "#!/bin/sh\nreq=$(cat)\ncase \"$req\" in\n*" + needle + "*)\n" +
		"printf '%s' '{\"decision\":\"deny\",\"reason\":\"blocked path\",\"rule_id\":\"path-rule\"}';;\n" +
		"*) printf '%s' '{\"decision\":\"allow\"}';;\nesac\n"
	path := filepath.Join(t.TempDir(), "path-provider.sh")
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatalf("write provider: %v", err)
	}
	t.Setenv(policy.ProviderEnv, path)
}

func codexPatchInput(patch string) map[string]interface{} {
	return map[string]interface{}{
		"session_id":      "codex-s1",
		"cwd":             "/repo",
		"hook_event_name": "PreToolUse",
		"tool_name":       "apply_patch",
		"tool_input":      map[string]interface{}{"command": patch},
	}
}

func assertCodexDeny(t *testing.T, out map[string]interface{}) {
	t.Helper()
	hso, ok := out["hookSpecificOutput"].(map[string]interface{})
	if !ok {
		t.Fatalf("response = %#v, want hookSpecificOutput deny", out)
	}
	if hso["hookEventName"] != "PreToolUse" || hso["permissionDecision"] != "deny" {
		t.Fatalf("hookSpecificOutput = %#v, want PreToolUse deny", hso)
	}
	if reason, _ := hso["permissionDecisionReason"].(string); reason == "" {
		t.Fatalf("hookSpecificOutput = %#v, want a reason", hso)
	}
}

func assertCodexNoOpinion(t *testing.T, out map[string]interface{}) {
	t.Helper()
	if out == nil || len(out) != 0 {
		t.Fatalf("response = %#v, want {} (no decision, no allow)", out)
	}
}

func TestCodexBashDenyUsesPreToolUseShape(t *testing.T) {
	logPath := setupPolicyTest(t, "codex", denyResponse)
	out := runHookWithInput(t, runPreTool, map[string]interface{}{
		"session_id":      "codex-s1",
		"cwd":             "/repo",
		"hook_event_name": "PreToolUse",
		"tool_name":       "Bash",
		"tool_input":      map[string]interface{}{"command": "claude --dangerously-skip-permissions"},
	})
	assertCodexDeny(t, out)
	assertDenialEvent(t, logPath)
}

func TestCodexObservedCallsAnswerEmptyObjectWithoutApproval(t *testing.T) {
	logPath := setupPolicyTest(t, "codex", codexAllowResponse)
	out := runHookWithInput(t, runPreTool, map[string]interface{}{
		"session_id": "codex-s1", "tool_name": "Bash",
		"tool_input": map[string]interface{}{"command": "ls"},
	})
	assertCodexNoOpinion(t, out)
	for _, event := range endpointEvents(t, logPath) {
		if action := event["event"].(map[string]interface{})["action"]; action == "approval.allowed" {
			t.Fatalf("codex pre-tool fabricated an approval.allowed event: %#v", event)
		}
	}
}

func TestCodexApplyPatchChecksEveryFileAndMoveTarget(t *testing.T) {
	patch := "*** Begin Patch\n" +
		"*** Update File: src/a.go\n@@\n-x\n+y\n" +
		"*** Add File: src/new.go\n+package src\n" +
		"*** Update File: src/old.go\n*** Move to: secret/renamed.go\n@@\n-x\n+y\n" +
		"*** Delete File: src/gone.go\n" +
		"*** End Patch"
	for _, blocked := range []string{"src/a.go", "src/new.go", "secret/renamed.go", "src/gone.go"} {
		t.Run("deny "+blocked, func(t *testing.T) {
			logPath := setupPolicyTest(t, "codex", codexAllowResponse)
			pathDenyProvider(t, blocked)
			out := runHookWithInput(t, runPreTool, codexPatchInput(patch))
			assertCodexDeny(t, out)
			event := lastEndpointEvent(t, logPath)
			if event["event"].(map[string]interface{})["action"] != "approval.denied" {
				t.Fatalf("last event = %#v, want approval.denied", event)
			}
		})
	}
	t.Run("all allowed", func(t *testing.T) {
		setupPolicyTest(t, "codex", codexAllowResponse)
		pathDenyProvider(t, "never-in-patch")
		assertCodexNoOpinion(t, runHookWithInput(t, runPreTool, codexPatchInput(patch)))
	})
}

func TestCodexApplyPatchSendsOneFileCandidatePerPath(t *testing.T) {
	setupPolicyTest(t, "codex", codexAllowResponse)
	seen := filepath.Join(t.TempDir(), "seen.log")
	script := "#!/bin/sh\ncat >> '" + seen + "'\nprintf '\\n' >> '" + seen + "'\nprintf '%s' '{\"decision\":\"allow\"}'\n"
	provider := filepath.Join(t.TempDir(), "recorder.sh")
	if err := os.WriteFile(provider, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv(policy.ProviderEnv, provider)
	patch := "*** Begin Patch\n*** Update File: a.go\n*** Update File: b.go\n*** Move to: c.go\n*** End Patch"
	assertCodexNoOpinion(t, runHookWithInput(t, runPreTool, codexPatchInput(patch)))
	data, err := os.ReadFile(seen)
	if err != nil {
		t.Fatal(err)
	}
	lines := 0
	for _, line := range splitNonEmpty(string(data)) {
		var req map[string]interface{}
		if err := json.Unmarshal([]byte(line), &req); err != nil {
			t.Fatalf("provider request not JSON: %v", err)
		}
		lines++
	}
	if lines != 3 {
		t.Fatalf("provider saw %d requests, want 3 (a.go, b.go, c.go)", lines)
	}
}

func splitNonEmpty(s string) []string {
	var out []string
	start := 0
	for i := 0; i <= len(s); i++ {
		if i == len(s) || s[i] == '\n' {
			if i > start {
				out = append(out, s[start:i])
			}
			start = i + 1
		}
	}
	return out
}

func TestCodexStrictDeniesUnparseableAndUnknownCalls(t *testing.T) {
	cases := map[string]map[string]interface{}{
		"apply_patch without paths": codexPatchInput("*** Begin Patch\n*** End Patch"),
		"apply_patch without text": {
			"session_id": "s", "tool_name": "apply_patch", "tool_input": map[string]interface{}{},
		},
		"Bash without command": {
			"session_id": "s", "tool_name": "Bash", "tool_input": map[string]interface{}{},
		},
		"unknown local tool": {
			"session_id": "s", "tool_name": "js_exec", "tool_input": map[string]interface{}{"code": "x"},
		},
		"other mcp tool": {
			"session_id": "s", "tool_name": "mcp__other__write", "tool_input": map[string]interface{}{},
		},
	}
	for name, input := range cases {
		t.Run(name, func(t *testing.T) {
			setupPolicyTest(t, "codex", codexAllowResponse)
			t.Setenv(policy.FailureModeEnv, "deny")
			assertCodexDeny(t, runHookWithInput(t, runPreTool, input))
		})
	}
}

func TestCodexStrictAllowsKnownBeaconReadOnlyMCPAndKnownBash(t *testing.T) {
	setupPolicyTest(t, "codex", codexAllowResponse)
	t.Setenv(policy.FailureModeEnv, "deny")
	assertCodexNoOpinion(t, runHookWithInput(t, runPreTool, map[string]interface{}{
		"session_id": "s", "tool_name": "mcp__beacon__search_activity", "tool_input": map[string]interface{}{"query": "x"},
	}))
	assertCodexNoOpinion(t, runHookWithInput(t, runPreTool, map[string]interface{}{
		"session_id": "s", "tool_name": "Bash", "tool_input": map[string]interface{}{"command": "ls"},
	}))
}

func TestCodexNonStrictUnknownToolAndEmptyPatchStayObserved(t *testing.T) {
	setupPolicyTest(t, "codex", codexAllowResponse)
	assertCodexNoOpinion(t, runHookWithInput(t, runPreTool, map[string]interface{}{
		"session_id": "s", "tool_name": "js_exec", "tool_input": map[string]interface{}{"code": "x"},
	}))
	assertCodexNoOpinion(t, runHookWithInput(t, runPreTool, codexPatchInput("*** Begin Patch\n*** End Patch")))
}

func TestStrictMissingProviderDeniesAtPreTool(t *testing.T) {
	for _, platform := range []string{"codex", "claude"} {
		t.Run(platform, func(t *testing.T) {
			setupPolicyTest(t, platform, codexAllowResponse)
			t.Setenv(policy.ProviderEnv, "")
			t.Setenv(policy.FailureModeEnv, "deny")
			assertCodexDeny(t, runHookWithInput(t, runPreTool, map[string]interface{}{
				"session_id": "s", "tool_name": "Bash", "tool_input": map[string]interface{}{"command": "ls"},
			}))
		})
	}
}

func TestStrictProviderFailureDeniesAtPreTool(t *testing.T) {
	for _, bad := range []string{"not json", "", "{}", `{"decision":"maybe"}`} {
		setupPolicyTest(t, "claude", bad)
		t.Setenv(policy.FailureModeEnv, "deny")
		assertCodexDeny(t, runHookWithInput(t, runPreTool, map[string]interface{}{
			"session_id": "s", "tool_name": "Bash", "tool_input": map[string]interface{}{"command": "ls"},
		}))
	}
}

// A payload that is not JSON must not be answered with the observing reply in strict mode, and the
// first thing written must be the deny rather than an allow-shaped object.
func TestStrictBadStdinDeniesBeforeAnyAllow(t *testing.T) {
	for _, platform := range []string{"claude", "codex"} {
		t.Run(platform, func(t *testing.T) {
			setupPolicyTest(t, platform, codexAllowResponse)
			t.Setenv(policy.FailureModeEnv, "deny")
			raw := runHookWithRawInput(t, runPreTool, []byte(`{"tool_name": `))
			var out map[string]interface{}
			dec := json.NewDecoder(bytes.NewReader(raw))
			if err := dec.Decode(&out); err != nil {
				t.Fatalf("stdout %q is not a JSON deny: %v", raw, err)
			}
			assertCodexDeny(t, out)
			if dec.More() {
				t.Fatalf("stdout %q carries more than the deny object", raw)
			}
		})
	}
}

func TestDefaultBadStdinStillAnswersObservingReply(t *testing.T) {
	setupPolicyTest(t, "claude", codexAllowResponse)
	raw := runHookWithRawInput(t, runPreTool, []byte(`{"tool_name": `))
	var out map[string]interface{}
	if err := json.Unmarshal(raw, &out); err != nil || len(out) != 0 {
		t.Fatalf("default bad stdin answered %q, want {}", raw)
	}
}
