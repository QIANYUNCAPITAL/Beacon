package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/sessionfs"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/policycontract"
)

// An allowance is a reviewed, exact exception to one rule, never another rule engine.
// It is inert unless an explicit project manifest is supplied by the local entry.
type allowance struct {
	ID               string    `json:"id"`
	State            string    `json:"state"`
	Project          string    `json:"project"`
	Platform         string    `json:"platform"`
	Action           string    `json:"action"`
	Tool             string    `json:"tool"`
	Kind             string    `json:"kind"`
	Target           string    `json:"target"`
	RuleID           string    `json:"rule_id"`
	RulesDir         string    `json:"rules_dir"`
	NotBefore        time.Time `json:"not_before"`
	ExpiresAt        time.Time `json:"expires_at"`
	ApprovedBy       string    `json:"approved_by"`
	Digest           string    `json:"digest"`
	ValidationDigest string    `json:"validation_digest"`
	Reason           string    `json:"reason"`
	SourceEvent      string    `json:"source_event"`
	ProviderSHA256   string    `json:"provider_sha256"`
}

type allowanceManifest struct {
	Schema int         `json:"schema"`
	Grants []allowance `json:"grants"`
}

// scopeDigest is an integrity binding, not a signature against the same OS user.
// A NUL-separated UTF-8 tuple is shared with the local approval CLI.
func (g allowance) scopeDigest() string {
	parts := []string{"beacon-allowance-v1", g.ID, g.Project, g.Platform, g.Action, g.Tool, g.Kind, g.Target, g.RuleID, g.RulesDir,
		g.NotBefore.UTC().Format(time.RFC3339), g.ExpiresAt.UTC().Format(time.RFC3339), g.Reason, g.SourceEvent}
	for _, part := range parts {
		if strings.ContainsRune(part, 0) {
			return ""
		}
	}
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(sum[:])
}

var executableHashOnce sync.Once
var executableHash string

func currentProviderSHA256() string {
	executableHashOnce.Do(func() {
		path, err := os.Executable()
		if err != nil {
			return
		}
		f, err := os.Open(path)
		if err != nil {
			return
		}
		defer f.Close()
		h := sha256.New()
		if _, err = io.Copy(h, f); err == nil {
			executableHash = hex.EncodeToString(h.Sum(nil))
		}
	})
	return executableHash
}

func readAllowances(path string) []allowance {
	if !filepath.IsAbs(path) {
		return nil
	}
	before, err := os.Lstat(path)
	if err != nil || !before.Mode().IsRegular() || before.Mode().Perm()&0022 != 0 {
		return nil
	}
	f, err := sessionfs.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || !os.SameFile(before, info) || info.Size() > 1024*1024 {
		return nil
	}
	var manifest allowanceManifest
	dec := json.NewDecoder(io.LimitReader(f, 1024*1024+1))
	if dec.Decode(&manifest) != nil || manifest.Schema != 1 || len(manifest.Grants) > 1000 {
		return nil
	}
	var extra any
	if dec.Decode(&extra) != io.EOF {
		return nil
	}
	return manifest.Grants
}

func (g allowance) matches(req policycontract.Request, rulesDir, ruleID string, now time.Time) bool {
	if g.State != "active" || g.ProviderSHA256 == "" || g.ProviderSHA256 != currentProviderSHA256() || g.Reason == "" || g.SourceEvent == "" || g.Digest != g.scopeDigest() || g.ID == "" || g.ApprovedBy == "" || len(g.Digest) != 64 || len(g.ValidationDigest) != 64 ||
		g.RulesDir != rulesDir || g.RuleID != ruleID || g.Project == "" || !filepath.IsAbs(g.Project) || filepath.Clean(g.Project) != g.Project ||
		req.Event.Session == nil || req.Event.Session.WorkingDirectory != g.Project || req.Event.Session.ID == "" ||
		g.Platform != req.Platform || g.Action != req.Event.Event.Action || g.Tool == "" || req.Event.Tool == nil || req.Event.Tool.Name != g.Tool ||
		g.NotBefore.IsZero() || g.ExpiresAt.IsZero() || g.NotBefore.Nanosecond() != 0 || g.ExpiresAt.Nanosecond() != 0 || now.Before(g.NotBefore) || !now.Before(g.ExpiresAt) ||
		g.ExpiresAt.Sub(g.NotBefore) > 24*time.Hour || g.Target == "" {
		return false
	}
	resolvedProject, err := filepath.EvalSymlinks(g.Project)
	if err != nil || resolvedProject != g.Project {
		return false
	}
	switch g.Kind {
	case "command":
		return g.Action == "command.executed" && req.Event.Command != nil && req.Event.Command.Command == g.Target
	case "file":
		if !strings.HasPrefix(g.Action, "file.") || req.Event.File == nil || req.Event.File.Path != g.Target || !filepath.IsAbs(g.Target) {
			return false
		}
		resolvedParent, err := filepath.EvalSymlinks(filepath.Dir(g.Target))
		if err != nil || resolvedParent != filepath.Dir(g.Target) {
			return false
		}
		if info, err := os.Lstat(g.Target); err == nil {
			if !info.Mode().IsRegular() {
				return false
			}
		} else if !os.IsNotExist(err) {
			return false
		}
		rel, err := filepath.Rel(g.Project, g.Target)
		return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && filepath.Clean(g.Target) == g.Target
	default:
		return false
	}
}

// A single append+sync must complete before an exception can allow. Failure keeps
// the original deny; it is not returned as a provider error (hooks fail open).
func auditAllowance(path string, req policycontract.Request, used []allowance, now time.Time) bool {
	if len(used) == 0 {
		return false
	}
	auditPath := filepath.Join(filepath.Dir(path), "allowance-audit.jsonl")
	event := req.Event
	event.Timestamp = asymptoteobserve.FormatTimestamp(now)
	event.Event.Action = "policy.exception.used"
	event.Event.Category = "policy"
	ids := make([]string, 0, len(used))
	for _, g := range used {
		ids = append(ids, g.ID+":"+g.Digest)
	}
	event.Message = "Reviewed exact allowances: " + strings.Join(ids, ",")
	event.Policy = &asymptoteobserve.PolicyInfo{ID: used[0].ID, Decision: "allow", Enforcement: "scoped-exception", Reason: event.Message}
	data, err := json.Marshal(event)
	if err != nil {
		return false
	}
	sum := sha256.Sum256(data)
	event.Event.ID = hex.EncodeToString(sum[:])
	data, err = json.Marshal(event)
	if err != nil {
		return false
	}
	if info, err := os.Lstat(auditPath); err == nil && !info.Mode().IsRegular() {
		return false
	} else if err != nil && !os.IsNotExist(err) {
		return false
	}
	f, err := asymptoteobserve.OpenRuntimeLogFile(auditPath, auditPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY)
	if err != nil {
		return false
	}
	defer f.Close()
	if f.Chmod(0600) != nil {
		return false
	}
	data = append(data, '\n')
	n, err := f.Write(data)
	return err == nil && n == len(data) && f.Sync() == nil
}
