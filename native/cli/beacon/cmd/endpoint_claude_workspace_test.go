package cmd

import "testing"

func TestClaudeSyncOptionsWorkspace(t *testing.T) {
	old := endpointClaudeOpts
	t.Cleanup(func() { endpointClaudeOpts = old })

	endpointClaudeOpts.print = true
	endpointClaudeOpts.workspace = "relative"
	endpointClaudeOpts.projectDir = "/tmp/p"
	if _, err := claudeSyncOptions(endpointClaudeSyncCmd); err == nil {
		t.Fatal("relative workspace must fail")
	}
	endpointClaudeOpts.workspace = "/tmp/ws"
	endpointClaudeOpts.projectDir = ""
	if _, err := claudeSyncOptions(endpointClaudeSyncCmd); err == nil {
		t.Fatal("workspace without --project-dir must fail")
	}
	endpointClaudeOpts.projectDir = "/tmp/p"
	opts, err := claudeSyncOptions(endpointClaudeSyncCmd)
	if err != nil || opts.Workspace != "/tmp/ws" || !opts.SingleProject {
		t.Fatalf("opts=%+v err=%v", opts, err)
	}
}
