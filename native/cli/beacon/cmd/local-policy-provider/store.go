package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/sessionfs"
)

var commitID = regexp.MustCompile(`^(?:[0-9a-f]{40}|[0-9a-f]{64})$`)

// Read CURRENT once per request. Each generation is an immutable Git export, so
// concurrent approval/rollback cannot mix rule files from two versions.
func policyRulesDir() (string, error) {
	store := os.Getenv("BEACON_LOCAL_POLICY_STORE")
	if store == "" {
		return os.Getenv("BEACON_LOCAL_POLICY_RULES"), nil
	}
	if !filepath.IsAbs(store) {
		return "", fmt.Errorf("policy store must be absolute")
	}
	file, err := sessionfs.Open(filepath.Join(store, "CURRENT"))
	if err != nil {
		return "", err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, 129))
	if err != nil {
		return "", err
	}
	sha := strings.TrimSpace(string(data))
	if !commitID.MatchString(sha) {
		return "", fmt.Errorf("invalid policy generation")
	}
	rules := filepath.Join(store, "releases", sha, "rules")
	info, err := sessionfs.Stat(rules)
	if err != nil {
		return "", err
	}
	if !info.IsDir() {
		return "", fmt.Errorf("published rules are not a directory")
	}
	return rules, nil
}
