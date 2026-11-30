package antigravitysession

import (
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"testing"
)

// agy read_file/write_file inputs captured from an isolated native session use Path.
func TestNativeFileToolPathIsRetained(t *testing.T) {
	for _, tc := range []struct{ name, action string }{{"read_file", "file.read"}, {"write_file", "file.modified"}} {
		t.Run(tc.name, func(t *testing.T) {
			var event schema.Event
			m := mapper{}
			m.applyTool(&event, ToolCall{Name: tc.name, Arguments: map[string]interface{}{"Path": "/work/rae/input.txt"}}, tc.action)
			if event.File == nil || event.File.Path != "/work/rae/input.txt" || event.Tool.Path != "/work/rae/input.txt" {
				t.Fatalf("native target path lost: file=%+v tool=%+v", event.File, event.Tool)
			}
		})
	}
}

func TestNativeReadFileOperation(t *testing.T) {
	var event schema.Event
	m := mapper{}
	m.applyTool(&event, ToolCall{Name: "read_file", Arguments: map[string]interface{}{"Path": "/work/rae/input.txt"}}, "file.read")
	if event.File == nil || event.File.Operation != "read" {
		t.Fatalf("read_file must remain read: %+v", event.File)
	}
}
