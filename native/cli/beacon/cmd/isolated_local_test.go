package cmd

import "testing"

func TestIsolatedMCPCLIRejectsImplicitAndSystemLogs(t *testing.T) {
	old := mcpOpts
	t.Cleanup(func() { mcpOpts = old })
	mcpOpts.isolated = true
	for _, user := range []bool{true, false} {
		mcpOpts.userMode, mcpOpts.systemMode = user, false
		mcpOpts.logPath = ""
		if !user {
			mcpOpts.logPath = "/tmp/rae-explicit-log.jsonl"
		}
		if err := runMCPServe(mcpServeCmd, nil); err == nil {
			t.Fatal("serve accepted implicit/system log")
		}
		if err := runMCPDoctor(mcpDoctorCmd, nil); err == nil {
			t.Fatal("doctor accepted implicit/system log")
		}
	}
}
