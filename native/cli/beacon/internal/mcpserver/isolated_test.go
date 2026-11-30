package mcpserver

import (
	"bytes"
	"strings"
	"testing"
)

func TestIsolatedMCPExposesOnlyLocalTools(t *testing.T) {
	s := New(Options{LogPath: t.TempDir() + "/runtime.jsonl", Isolated: true})
	if err := s.HasExpectedTools(); err != nil {
		t.Fatal(err)
	}
	if len(s.ToolNames()) != 7 {
		t.Fatalf("unexpected tools: %v", s.ToolNames())
	}
	for _, name := range s.ToolNames() {
		if strings.HasPrefix(name, "intel_") {
			t.Fatal(name)
		}
	}
	var output bytes.Buffer
	err := s.ServeStdio(t.Context(), strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"intel_check_installed","arguments":{}}}`+"\n"), &output)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), "unknown tool") {
		t.Fatal(output.String())
	}
}
