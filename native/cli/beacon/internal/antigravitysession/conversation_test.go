package antigravitysession

import "testing"

func TestSelectedConversationExcludesOtherTranscriptsAndSummaryRows(t *testing.T) {
	f := newFixture(t)
	f.writeConversation(t, "selected", fullTranscriptName, fixtureSteps)
	f.writeConversation(t, "other", fullTranscriptName, fixtureSteps)
	f.writeSummaries(t, map[string]string{"selected": "[\"file:///work/selected\"]", "other": "[\"file:///work/not-authorized\"]"})
	store := NewStore(f.brainDir)
	store.ConversationID = "selected"
	refs, err := store.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(refs) != 1 || refs[0].ID != "selected" || refs[0].Summary.WorkingDirectory != "/work/selected" {
		t.Fatalf("unexpected refs: %+v", refs)
	}
	summaries, err := store.readSummaries()
	if err != nil || len(summaries) != 1 {
		t.Fatalf("unexpected summaries: %+v, %v", summaries, err)
	}
	opts := f.options()
	opts.ConversationID = "selected"
	first, err := CollectOnce(opts)
	if err != nil || first.Sessions != 1 || first.EventsEmitted == 0 {
		t.Fatalf("first: %+v, %v", first, err)
	}
	second, err := CollectOnce(opts)
	if err != nil || second.EventsEmitted != 0 {
		t.Fatalf("second: %+v, %v", second, err)
	}
}

func TestSelectedConversationRejectsPaths(t *testing.T) {
	for _, id := range []string{".", "..", "../private", "other/nested"} {
		store := NewStore(t.TempDir())
		store.ConversationID = id
		if _, err := store.List(); err == nil {
			t.Fatal("accepted path", id)
		}
	}
}

func TestWorkspaceSelectsOnlyMatchingSummaryRows(t *testing.T) {
	f := newFixture(t)
	f.writeConversation(t, "selected", fullTranscriptName, fixtureSteps)
	f.writeConversation(t, "other", fullTranscriptName, fixtureSteps)
	f.writeSummaries(t, map[string]string{"selected": "[\"file:///work/selected%20project\"]", "other": "[\"file:///not-authorized\"]", "unrelated-bad-json": "not-json", "multi-root": "[\"file:///private\",\"file:///work/selected%20project\"]"})
	store := NewStore(f.brainDir)
	store.Workspace = "/work/selected project"
	refs, err := store.List()
	if err != nil || len(refs) != 1 || refs[0].ID != "selected" {
		t.Fatalf("workspace: %+v %v", refs, err)
	}
	store.Workspace = "/work/empty"
	refs, err = store.List()
	if err != nil || len(refs) != 0 {
		t.Fatalf("empty workspace: %+v %v", refs, err)
	}
	store.DBPath = "/missing/metadata.sqlite"
	if _, err = store.List(); err == nil {
		t.Fatal("missing summaries fell back to global scan")
	}
}
