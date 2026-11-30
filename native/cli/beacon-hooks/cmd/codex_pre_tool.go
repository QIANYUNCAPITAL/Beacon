package cmd

import (
	"strings"

	hookdiff "github.com/asymptote-labs/agent-beacon/cli/beacon-hooks/internal/diff"
	"github.com/asymptote-labs/agent-beacon/cli/beacon-hooks/internal/logging"
	"github.com/asymptote-labs/agent-beacon/cli/beacon-hooks/internal/policy"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/policycontract"
)

// codexPlatform is the --platform value for Codex CLI.
const codexPlatform = "codex"

// codexStrictRuleID labels denials Beacon itself raises in strict mode for a Codex call it cannot
// evaluate, so they are distinguishable from a provider's own deny.
const codexStrictRuleID = "codex-strict-unevaluable-call"

// codexBeaconReadOnlyMCPTools are the Beacon MCP server's read-only tools (server "beacon"), the
// only MCP calls strict mode lets through on Codex without asking the provider to find them
// unknown. Codex names MCP tools mcp__<server>__<tool>.
var codexBeaconReadOnlyMCPTools = map[string]bool{
	"mcp__beacon__search_activity":       true,
	"mcp__beacon__summarize_activity":    true,
	"mcp__beacon__get_activity_event":    true,
	"mcp__beacon__list_activity_filters": true,
	"mcp__beacon__search_memory":         true,
	"mcp__beacon__get_memory":            true,
	"mcp__beacon__get_memory_context":    true,
}

// enforceCodexPolicy is the Codex PreToolUse policy gate.
//
//   - Bash has the Claude shape (tool_input.command) and goes through the shared seam unchanged.
//   - apply_patch carries a whole patch envelope in tool_input.command. Its paths come from
//     hookdiff.PatchPaths (Add/Update/Delete and every Move to destination) and each path is sent
//     to the same provider as its own file.modified candidate; any deny denies the whole call.
//   - In strict mode (BEACON_POLICY_FAILURE_MODE=deny) a call Beacon cannot evaluate is denied:
//     an apply_patch with no readable path, a Bash call without a command, and every other local
//     tool other than the known read-only Beacon MCP tools. Shell intent hidden inside other tools
//     (for example a JS exec tool) is not guessed at.
//
// Outside strict mode unknown tools keep the default observing behavior.
func enforceCodexPolicy(logger *logging.Logger, input map[string]interface{}, sessionID string, phase policycontract.Phase) *policyDenial {
	if !policy.Enabled() || duplicateCursorRun {
		return nil
	}
	strict := policy.Strict()
	toolName := getFirstStr(input, "tool_name", "toolName")
	toolInput := resolveToolInput(input)

	switch {
	case strings.EqualFold(toolName, "apply_patch"):
		patch, _ := toolInput["command"].(string)
		paths := hookdiff.PatchPaths(patch)
		if len(paths) == 0 {
			if strict {
				return codexStrictDeny(logger, input, sessionID, phase, "apply_patch with no readable file path (policy failure mode is deny)")
			}
			return enforcePolicy(logger, input, sessionID, phase)
		}
		for _, path := range paths {
			perFile := map[string]interface{}{}
			for key, value := range input {
				perFile[key] = value
			}
			perFile["tool_name"] = "apply_patch"
			perFile["tool_input"] = map[string]interface{}{"file_path": path}
			candidate := newPolicyCandidate(perFile, sessionID)
			candidate.action, candidate.category = "file.modified", "file"
			if file, ok := candidate.fields["file"].(map[string]interface{}); ok {
				file["operation"] = "modify"
			}
			if denial := enforcePolicyCandidate(logger, perFile, candidate, phase); denial != nil {
				return denial
			}
		}
		return nil
	case toolName == "Bash":
		command, _ := toolInput["command"].(string)
		if strict && strings.TrimSpace(command) == "" {
			return codexStrictDeny(logger, input, sessionID, phase, "Bash call without a command (policy failure mode is deny)")
		}
		return enforcePolicy(logger, input, sessionID, phase)
	case strict && !codexBeaconReadOnlyMCPTools[toolName]:
		return codexStrictDeny(logger, input, sessionID, phase, "Unknown Codex tool "+toolName+" cannot be evaluated (policy failure mode is deny)")
	default:
		return enforcePolicy(logger, input, sessionID, phase)
	}
}

// codexStrictDeny records and returns a denial Beacon raises itself for a call it cannot evaluate.
func codexStrictDeny(logger *logging.Logger, input map[string]interface{}, sessionID string, phase policycontract.Phase, reason string) *policyDenial {
	deny := policyDenyFor(reason, phase)
	if deny == nil {
		return nil
	}
	candidate := newPolicyCandidate(input, sessionID)
	emitPolicyDenied(logger, input, candidate, policycontract.Response{
		Decision: policycontract.DecisionDeny,
		Reason:   reason,
		RuleID:   codexStrictRuleID,
		Severity: "high",
		Mode:     "enforce",
	}, reason)
	return deny
}
