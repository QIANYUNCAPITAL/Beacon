package codexsession

import (
	"database/sql"
	"path/filepath"
	"testing"
)

func TestWorkspaceIndexFindsNewSessionsWithoutScanningOthers(t *testing.T) {
	root := t.TempDir()
	workspace := filepath.Join(root, "project")
	index := filepath.Join(root, "state.sqlite")
	db, err := sql.Open("sqlite", index)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err = db.Exec("CREATE TABLE threads(cwd TEXT, rollout_path TEXT)"); err != nil {
		t.Fatal(err)
	}
	store, err := NewStore(root)
	if err != nil {
		t.Fatal(err)
	}
	store.Workspace, store.IndexDB = workspace, index
	add := func(id, cwd string) {
		path := filepath.Join(root, "sessions", id+".jsonl")
		writeFile(t, path, sessionMetaLine(id, cwd)+"\n")
		if _, err := db.Exec("INSERT INTO threads VALUES (?,?)", cwd, path); err != nil {
			t.Fatal(err)
		}
	}
	add("selected", workspace)
	add("other", "/not-authorized")
	refs, err := store.List()
	if err != nil || len(refs) != 1 || refs[0].ID != "selected" {
		t.Fatalf("first: %+v %v", refs, err)
	}
	add("new-session", workspace)
	refs, err = store.List()
	if err != nil || len(refs) != 2 {
		t.Fatalf("new session not found: %+v %v", refs, err)
	}
	store.IndexDB = filepath.Join(root, "missing.sqlite")
	if _, err := store.List(); err == nil {
		t.Fatal("missing index fell back to global scan")
	}
}
