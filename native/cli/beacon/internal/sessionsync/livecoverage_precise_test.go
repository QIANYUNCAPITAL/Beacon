package sessionsync

import (
	"testing"
	"time"
)

func TestPreciseToolsPreHookDoesNotSuppressCompletion(t *testing.T) {
	now := time.Now().UTC()
	c := LiveCoverage{From: map[string]time.Time{"s": now}, ActionFrom: map[string]map[string]time.Time{"s": {"tool.invoked": now}}, PreciseTools: true}
	if !c.Suppresses("s", "tool.invoked", now.UnixMilli()) {
		t.Fatal("pretool duplicate should be suppressed")
	}
	for _, action := range []string{"mcp.tool_invoked", "file.modified", "file.read", "command.executed", "tool.completed", "tool.failed"} {
		if c.Suppresses("s", action, now.UnixMilli()) {
			t.Fatalf("unobserved completion %s suppressed", action)
		}
	}
	c.ActionFrom["s"]["mcp.tool_invoked"] = now
	if !c.Suppresses("s", "mcp.tool_invoked", now.UnixMilli()) {
		t.Fatal("observed completion should deduplicate")
	}
	if c.Suppresses("other", "mcp.tool_invoked", now.UnixMilli()) {
		t.Fatal("cross session suppression")
	}
}
