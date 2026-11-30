package claudesession

import "testing"

func TestHookRejectionIsNotAnExecutedCommand(t *testing.T) {
	for _, typedRejection := range []bool{true, false} {
		records := decodeFixture(t, []string{userLine("s", "u1", "test"), assistantLine("s", "a1"), toolResultLine("s", "r1", "toolu_bash", "PreToolUse:Bash hook error: RAE_DENY", true)})
		if typedRejection {
			records[2].Entry.PermissionDecision = map[string]interface{}{"decision": "reject", "source": "hook", "reasonCode": "hook:PreToolUse"}
		}
		mapped := MapSession(SessionRef{ID: "s", Path: "/tmp/rae-hook.jsonl", ProjectPath: "/tmp/rae"}, records, MapOptions{})
		last := mapped[len(mapped)-1].Event
		if typedRejection {
			if last.Event.Action != "tool.failed" || last.Command != nil || last.Approval == nil || last.Approval.Decision != "deny" {
				t.Fatalf("rejection became execution: %+v", last)
			}
		} else if last.Event.Action != "command.executed" {
			t.Fatal("tool output text alone must not manufacture permission provenance")
		}
	}
}
