package codexsession

import (
	"path/filepath"
	"testing"
)

func TestSessionFileSkipsOtherSessionsAndGlobalIndex(t *testing.T) {
	root := t.TempDir()
	selected := filepath.Join(root, "sessions", "selected.jsonl")
	writeFile(t, selected, sessionMetaLine("selected", "/tmp/rae-selected")+"\n"+messageLine("user", "u1", "RAE only selected")+"\n")
	writeFile(t, filepath.Join(root, "sessions", "other.jsonl"), sessionMetaLine("other", "/tmp/not-authorized")+"\n")
	writeFile(t, filepath.Join(root, "session_index.jsonl"), `{"id":"selected","thread_name":"must not attach global index"}`+"\n")
	store, err := NewStore(root)
	if err != nil {
		t.Fatal(err)
	}
	store.SessionFile = selected
	refs, err := store.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(refs) != 1 || refs[0].ID != "selected" || refs[0].Index != nil {
		t.Fatalf("unexpected refs: %+v", refs)
	}
	opts := CollectOptions{CodexDir: root, SessionFile: selected, StatePath: filepath.Join(root, "state.json"), LogPath: filepath.Join(root, "runtime.jsonl"), Write: true, UserMode: true}
	first, err := CollectOnce(opts)
	if err != nil {
		t.Fatal(err)
	}
	if first.Sessions != 1 || first.EventsEmitted == 0 {
		t.Fatalf("unexpected first sweep: %+v", first)
	}
	second, err := CollectOnce(opts)
	if err != nil {
		t.Fatal(err)
	}
	if second.EventsEmitted != 0 {
		t.Fatalf("duplicates: %+v", second)
	}
}
