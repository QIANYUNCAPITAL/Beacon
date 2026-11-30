package main

import (
	"bytes"
	"encoding/json"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/policycontract"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func allowanceFixture(t *testing.T, rules string) (policycontract.Request, allowance) {
	t.Helper()
	var req policycontract.Request
	input := `{"version":"1","phase":"pre-tool","platform":"claude","event":{"event":{"action":"command.executed"},"command":{"command":"touch RAE_POLICY_SENTINEL"},"tool":{"name":"Bash"},"session":{"id":"RAE-session","working_directory":"/RAE-project"}}}`
	if err := json.Unmarshal([]byte(input), &req); err != nil {
		t.Fatal(err)
	}
	g := allowance{ID: "RAE-grant", State: "active", Project: "/RAE-project", Platform: "claude", Action: "command.executed", Tool: "Bash", Kind: "command", Target: "touch RAE_POLICY_SENTINEL", RuleID: "rae-test", RulesDir: rules, NotBefore: time.Now().UTC().Truncate(time.Second).Add(-time.Minute), ExpiresAt: time.Now().UTC().Truncate(time.Second).Add(time.Minute), ApprovedBy: "RAE synthetic reviewer", Digest: strings.Repeat("a", 64), ValidationDigest: strings.Repeat("b", 64)}
	project, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	g.Project = project
	req.Event.Session.WorkingDirectory = project
	g.ProviderSHA256 = currentProviderSHA256()
	g.Reason = "RAE exact synthetic scope"
	g.SourceEvent = "RAE source"
	g.Digest = g.scopeDigest()
	return req, g
}

func TestAllowanceExactScope(t *testing.T) {
	req, g := allowanceFixture(t, "/RAE-rules")
	now := time.Now().UTC().Truncate(time.Second)
	if !g.matches(req, "/RAE-rules", "rae-test", now) {
		t.Fatal("exact active scope did not match")
	}
	cases := map[string]func(*allowance){
		"different-provider": func(g *allowance) { g.ProviderSHA256 = strings.Repeat("0", 64) },
		"revoked":            func(g *allowance) { g.State = "revoked" },
		"expired":            func(g *allowance) { g.ExpiresAt = now },
		"not-yet-active":     func(g *allowance) { g.NotBefore = now.Add(time.Minute) },
		"too-long":           func(g *allowance) { g.ExpiresAt = now.Add(25 * time.Hour) },
		"project":            func(g *allowance) { g.Project = "/RAE-other" },
		"action":             func(g *allowance) { g.Action = "file.modified" },
		"platform":           func(g *allowance) { g.Platform = "antigravity" },
		"tool":               func(g *allowance) { g.Tool = "Other" },
		"target":             func(g *allowance) { g.Target += "_OTHER" },
		"rule":               func(g *allowance) { g.RuleID = "other-rule" },
		"version":            func(g *allowance) { g.RulesDir = "/RAE-new-generation" },
		"unvalidated":        func(g *allowance) { g.ValidationDigest = "" },
		"unapproved":         func(g *allowance) { g.ApprovedBy = "" },
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			copy := g
			change(&copy)
			copy.Digest = copy.scopeDigest()
			if copy.matches(req, "/RAE-rules", "rae-test", now) {
				t.Fatal("scope escaped")
			}
		})
	}
}

func TestAllowanceDigestBindsReviewScope(t *testing.T) {
	req, g := allowanceFixture(t, "/RAE-rules")
	g.Reason = "changed after review"
	if g.matches(req, "/RAE-rules", "rae-test", time.Now().UTC()) {
		t.Fatal("review digest did not bind reason")
	}
}

func TestProviderAllowanceFallsBackToOriginalDeny(t *testing.T) {
	rules := policyFixture(t, "enforce-capable")
	req, g := allowanceFixture(t, rules)
	manifest := filepath.Join(t.TempDir(), "allowances.json")
	t.Setenv("BEACON_LOCAL_ALLOWANCES", manifest)
	write := func(g allowance) {
		g.Digest = g.scopeDigest()
		data, _ := json.Marshal(allowanceManifest{Schema: 1, Grants: []allowance{g}})
		if err := os.WriteFile(manifest, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	run := func() policycontract.Response {
		input, _ := json.Marshal(req)
		var out bytes.Buffer
		if err := evaluate(bytes.NewReader(input), &out, rules); err != nil {
			t.Fatal(err)
		}
		var response policycontract.Response
		if err := json.Unmarshal(out.Bytes(), &response); err != nil {
			t.Fatal(err)
		}
		return response
	}
	if run().Decision != "deny" {
		t.Fatal("missing manifest changed original deny")
	}
	write(g)
	if r := run(); r.Decision != "allow" || r.Mode != "scoped-exception" {
		t.Fatal(r)
	}
	audit := filepath.Join(filepath.Dir(manifest), "allowance-audit.jsonl")
	data, err := os.ReadFile(audit)
	if err != nil || !bytes.Contains(data, []byte("policy.exception.used")) {
		t.Fatal("allow lacked real audit", err)
	}
	original := append([]byte{}, data...)
	for _, state := range []string{"revoked", "pending"} {
		copy := g
		copy.State = state
		write(copy)
		if run().Decision != "deny" {
			t.Fatal(state)
		}
	}
	copy := g
	copy.ExpiresAt = time.Now().Add(-time.Second)
	write(copy)
	if run().Decision != "deny" {
		t.Fatal("expired")
	}
	os.WriteFile(manifest, []byte("broken-json"), 0600)
	if run().Decision != "deny" {
		t.Fatal("broken manifest")
	}
	write(g)
	link := manifest + "-link"
	if err := os.Symlink(manifest, link); err != nil {
		t.Fatal(err)
	}
	t.Setenv("BEACON_LOCAL_ALLOWANCES", link)
	if run().Decision != "deny" {
		t.Fatal("symlink manifest")
	}
	t.Setenv("BEACON_LOCAL_ALLOWANCES", manifest)
	// A matching grant for rae-test must not erase another matching enforce rule.
	source, err := os.ReadFile(filepath.Join(rules, "test.rule.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(rules, "second.rule.yaml"), bytes.Replace(source, []byte("id: rae-test"), []byte("id: rae-second"), 1), 0600)
	if run().Decision != "deny" {
		t.Fatal("uncovered second finding allowed")
	}
	data, _ = os.ReadFile(audit)
	if !bytes.Equal(data, original) {
		t.Fatal("denied request recorded as allowed")
	}
	os.Remove(filepath.Join(rules, "second.rule.yaml"))
	os.Remove(audit)
	os.Mkdir(audit, 0700)
	if run().Decision != "deny" {
		t.Fatal("audit failure weakened decision")
	}
}

func TestAllowanceFileScopeRejectsSymlinkChanges(t *testing.T) {
	req, g := allowanceFixture(t, "/RAE-rules")
	g.Action = "file.modified"
	g.Kind = "file"
	g.Tool = "Write"
	g.Target = filepath.Join(g.Project, ".mcp.json")
	req.Event.Event.Action = g.Action
	req.Event.Tool.Name = g.Tool
	// Decode only the file field to avoid constructing a second event type.
	fragment, _ := json.Marshal(map[string]any{"file": map[string]string{"path": g.Target}})
	json.Unmarshal(fragment, &req.Event)
	g.Digest = g.scopeDigest()
	now := time.Now().UTC()
	if !g.matches(req, "/RAE-rules", "rae-test", now) {
		t.Fatal("new exact file path failed")
	}
	outside := filepath.Join(t.TempDir(), "outside.json")
	os.WriteFile(outside, []byte("RAE"), 0600)
	if err := os.Symlink(outside, g.Target); err != nil {
		t.Fatal(err)
	}
	if g.matches(req, "/RAE-rules", "rae-test", now) {
		t.Fatal("file symlink received allowance")
	}
	os.Remove(g.Target)
	realDir := filepath.Join(g.Project, "real")
	os.Mkdir(realDir, 0700)
	linked := filepath.Join(g.Project, "linked")
	os.Symlink(realDir, linked)
	g.Target = filepath.Join(linked, ".mcp.json")
	req.Event.File.Path = g.Target
	g.Digest = g.scopeDigest()
	if g.matches(req, "/RAE-rules", "rae-test", now) {
		t.Fatal("parent symlink received allowance")
	}
}
