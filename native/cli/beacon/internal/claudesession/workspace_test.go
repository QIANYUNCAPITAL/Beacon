package claudesession

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func wsLine(uuid, cwd string) string {
	return strings.Replace(userLine("s", uuid, "hi"), `"cwd":"/tmp/repo"`, `"cwd":"`+cwd+`"`, 1)
}

func TestWorkspaceListUsesHeadCWDOnly(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "-tmp-a-b") // both /tmp/a-b and /tmp/a/b encode here
	target := "/tmp/a/b"
	writeFile(t, filepath.Join(dir, "match.jsonl"), wsLine("u1", "/tmp/a/b/")+"\n")
	writeFile(t, filepath.Join(dir, "other.jsonl"), wsLine("u2", "/tmp/a-b")+"\n")
	writeFile(t, filepath.Join(dir, "unknown.jsonl"), `{"type":"summary"}`+"\n")
	// Forged index claims every file belongs to the target.
	idx := `{"version":1,"entries":[`
	for i, n := range []string{"match", "other", "unknown"} {
		if i > 0 {
			idx += ","
		}
		idx += `{"sessionId":"` + n + `","fullPath":"` + filepath.Join(dir, n+".jsonl") + `","projectPath":"` + target + `"}`
	}
	writeFile(t, filepath.Join(dir, "sessions-index.json"), idx+"]}")

	store := &Store{ProjectsDir: dir, SingleProject: true, Workspace: target}
	refs, err := store.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(refs) != 1 || refs[0].ID != "match" || refs[0].ProjectPath != target {
		t.Fatalf("unexpected refs: %+v", refs)
	}
	// Without a workspace the stale index is still trusted, unchanged behavior.
	all, _ := (&Store{ProjectsDir: dir, SingleProject: true}).List()
	if len(all) != 3 {
		t.Fatalf("no-workspace behavior changed: %d", len(all))
	}
}

func TestWorkspaceRelativeRejected(t *testing.T) {
	store := &Store{ProjectsDir: t.TempDir(), SingleProject: true, Workspace: "rel/path"}
	if _, err := store.List(); err == nil {
		t.Fatal("expected error for relative workspace")
	}
}

func TestWorkspaceReadRejectsMutationAfterList(t *testing.T) {
	root := t.TempDir()
	target := "/tmp/proj"
	path := filepath.Join(root, "s.jsonl")
	writeFile(t, path, wsLine("u1", target)+"\n")
	store := &Store{ProjectsDir: root, SingleProject: true, Workspace: target}
	refs, err := store.List()
	if err != nil || len(refs) != 1 {
		t.Fatalf("list: %v %+v", err, refs)
	}
	if recs, _, err := store.Read(refs[0]); err != nil || len(recs) != 1 {
		t.Fatalf("read before mutation: %v %d", err, len(recs))
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString(wsLine("u2", "/tmp/foreign") + "\n")
	f.Close()
	recs, _, err := store.Read(refs[0])
	if err == nil || len(recs) != 0 {
		t.Fatalf("expected rejection, got %d records err=%v", len(recs), err)
	}
	// Head replaced with a cwd-less file: unknown, rejected.
	writeFile(t, path, `{"type":"summary"}`+"\n")
	if recs, _, err := store.Read(refs[0]); err == nil || len(recs) != 0 {
		t.Fatalf("expected rejection of unknown cwd, got %d err=%v", len(recs), err)
	}
}

func TestWorkspaceCollectPropagates(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "p")
	writeFile(t, filepath.Join(dir, "a.jsonl"), wsLine("u1", "/tmp/want")+"\n")
	writeFile(t, filepath.Join(dir, "b.jsonl"), wsLine("u2", "/tmp/other")+"\n")
	opts := CollectOptions{ProjectsDir: dir, SingleProject: true, Workspace: "/tmp/want",
		StatePath: filepath.Join(root, "state.json"), LogPath: filepath.Join(root, "log.jsonl"), Write: true, UserMode: true}
	sum, err := CollectOnce(opts)
	if err != nil {
		t.Fatal(err)
	}
	if sum.Sessions != 1 {
		t.Fatalf("unexpected summary: %+v", sum)
	}
}
