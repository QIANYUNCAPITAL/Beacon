package codexsession

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/sessionsync"
)

// workspaceFiles reads only matching rows from the native client index. It never
// falls back to scanning every rollout when the index is missing or incompatible.
func (s *Store) workspaceFiles() ([]string, error) {
	if !filepath.IsAbs(s.Workspace) || s.IndexDB == "" {
		return nil, fmt.Errorf("workspace selection requires an absolute workspace and explicit --index-db")
	}
	db, err := sessionsync.OpenSQLite(s.IndexDB, "busy_timeout(1000)")
	if err != nil {
		return nil, fmt.Errorf("open native Codex index: %w", err)
	}
	defer db.Close()
	rows, err := db.Query("SELECT rollout_path FROM threads WHERE cwd = ? ORDER BY rollout_path", s.Workspace)
	if err != nil {
		return nil, fmt.Errorf("native Codex index schema unavailable; use --session-file: %w", err)
	}
	defer rows.Close()
	var paths []string
	for rows.Next() {
		var path string
		if err := rows.Scan(&path); err != nil {
			return nil, err
		}
		rel, err := filepath.Rel(s.SessionsDir, path)
		if err != nil || !filepath.IsAbs(path) || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return nil, fmt.Errorf("indexed Codex session is outside its sessions directory")
		}
		paths = append(paths, path)
	}
	return paths, rows.Err()
}
