package claudesession

import (
	"path/filepath"
	"testing"
)

func TestSingleProjectExcludesSiblingSessions(t *testing.T) {
	root := t.TempDir()
	allowed := filepath.Join(root, "allowed")
	writeFile(t, filepath.Join(allowed, "allowed-session.jsonl"), userLine("allowed-session", "u1", "RAE allowed")+"\n")
	writeFile(t, filepath.Join(root, "other", "other-session.jsonl"), userLine("other-session", "u2", "not authorized")+"\n")
	store := &Store{ProjectsDir: allowed, SingleProject: true}
	refs, err := store.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(refs) != 1 || refs[0].ID != "allowed-session" {
		t.Fatalf("unexpected sessions: %+v", refs)
	}
	state, log := filepath.Join(root, "state.json"), filepath.Join(root, "runtime.jsonl")
	opts := CollectOptions{ProjectsDir: allowed, SingleProject: true, StatePath: state, LogPath: log, Write: true, UserMode: true}
	first, err := CollectOnce(opts)
	if err != nil {
		t.Fatal(err)
	}
	if first.Sessions != 1 || first.EventsEmitted != 2 {
		t.Fatalf("unexpected first sweep: %+v", first)
	}
	second, err := CollectOnce(opts)
	if err != nil {
		t.Fatal(err)
	}
	if second.EventsEmitted != 0 {
		t.Fatalf("duplicate events: %+v", second)
	}
}
