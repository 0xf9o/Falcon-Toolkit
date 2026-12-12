package storage

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

var validWorkspaceName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$`)

// WorkspaceInfo describes an isolated Falcon assessment workspace.
type WorkspaceInfo struct {
	Name      string    `json:"name"`
	Path      string    `json:"path"`
	DBPath    string    `json:"db_path"`
	Active    bool      `json:"active"`
	CreatedAt time.Time `json:"created_at"`
}

// WorkspaceManager isolates SQLite databases, scope rules, and baselines under .falcon/workspaces/<name>/.
type WorkspaceManager struct {
	baseDir string
}

// NewWorkspaceManager initializes a manager rooted at baseDir (defaults to ".falcon/workspaces").
func NewWorkspaceManager(baseDir string) *WorkspaceManager {
	if strings.TrimSpace(baseDir) == "" {
		baseDir = filepath.Join(".falcon", "workspaces")
	}
	return &WorkspaceManager{baseDir: baseDir}
}

// BaseDir returns the root directory storing all workspaces.
func (wm *WorkspaceManager) BaseDir() string {
	return wm.baseDir
}

func (wm *WorkspaceManager) activeMarkerPath() string {
	return filepath.Join(filepath.Dir(wm.baseDir), "active_workspace")
}

// ValidateName ensures a workspace name is safe against path traversal.
func ValidateWorkspaceName(name string) (string, error) {
	clean := strings.TrimSpace(name)
	if !validWorkspaceName.MatchString(clean) {
		return "", fmt.Errorf("invalid workspace name %q: must match ^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$", name)
	}
	return clean, nil
}

// WorkspaceDir returns the directory for a validated workspace name.
func (wm *WorkspaceManager) WorkspaceDir(name string) (string, error) {
	clean, err := ValidateWorkspaceName(name)
	if err != nil {
		return "", err
	}
	return filepath.Join(wm.baseDir, clean), nil
}

// DBPath returns the SQLite database path for a workspace.
func (wm *WorkspaceManager) DBPath(name string) (string, error) {
	dir, err := wm.WorkspaceDir(name)
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "falcon.db"), nil
}

// Active returns the currently selected workspace name, defaulting to "default".
func (wm *WorkspaceManager) Active() string {
	data, err := os.ReadFile(wm.activeMarkerPath())
	if err == nil {
		if name, err := ValidateWorkspaceName(string(data)); err == nil {
			return name
		}
	}
	return "default"
}

func (wm *WorkspaceManager) setActive(name string) error {
	marker := wm.activeMarkerPath()
	if err := os.MkdirAll(filepath.Dir(marker), 0755); err != nil {
		return fmt.Errorf("creating falcon state directory: %w", err)
	}
	return os.WriteFile(marker, []byte(name+"\n"), 0644)
}

// Create initializes a new isolated workspace directory and SQLite database.
func (wm *WorkspaceManager) Create(name string) (*WorkspaceInfo, error) {
	clean, err := ValidateWorkspaceName(name)
	if err != nil {
		return nil, err
	}

	dir := filepath.Join(wm.baseDir, clean)
	if _, err := os.Stat(dir); err == nil {
		return nil, fmt.Errorf("workspace %q already exists", clean)
	}

	if err := os.MkdirAll(dir, 0755); err != nil {
		return nil, fmt.Errorf("creating workspace directory: %w", err)
	}

	dbPath := filepath.Join(dir, "falcon.db")
	db, err := Open(dbPath)
	if err != nil {
		return nil, err
	}
	_ = db.Close()

	info := WorkspaceInfo{
		Name:      clean,
		Path:      dir,
		DBPath:    dbPath,
		CreatedAt: time.Now().UTC(),
	}

	metaBytes, err := json.MarshalIndent(info, "", "  ")
	if err == nil {
		_ = os.WriteFile(filepath.Join(dir, "workspace.json"), metaBytes, 0644)
	}

	return &info, nil
}

// EnsureExists creates the workspace if it does not yet exist and returns its info.
func (wm *WorkspaceManager) EnsureExists(name string) (*WorkspaceInfo, error) {
	clean, err := ValidateWorkspaceName(name)
	if err != nil {
		return nil, err
	}
	dir := filepath.Join(wm.baseDir, clean)
	if _, err := os.Stat(dir); os.IsNotExist(err) {
		return wm.Create(clean)
	}
	return &WorkspaceInfo{
		Name:   clean,
		Path:   dir,
		DBPath: filepath.Join(dir, "falcon.db"),
		Active: wm.Active() == clean,
	}, nil
}

// Use switches the active workspace and opens its isolated SQLite database.
func (wm *WorkspaceManager) Use(name string) (*WorkspaceInfo, *DB, error) {
	clean, err := ValidateWorkspaceName(name)
	if err != nil {
		return nil, nil, err
	}

	dir := filepath.Join(wm.baseDir, clean)
	if _, err := os.Stat(dir); os.IsNotExist(err) {
		return nil, nil, fmt.Errorf("workspace %q does not exist (create it with 'ws create %s')", clean, clean)
	}

	dbPath := filepath.Join(dir, "falcon.db")
	db, err := Open(dbPath)
	if err != nil {
		return nil, nil, err
	}

	if err := wm.setActive(clean); err != nil {
		_ = db.Close()
		return nil, nil, err
	}

	return &WorkspaceInfo{
		Name:   clean,
		Path:   dir,
		DBPath: dbPath,
		Active: true,
	}, db, nil
}

// OpenOrCreate opens a workspace, creating it if it is the default or requested workspace.
func (wm *WorkspaceManager) OpenOrCreate(name string) (*WorkspaceInfo, *DB, error) {
	if _, err := wm.EnsureExists(name); err != nil {
		return nil, nil, err
	}
	return wm.Use(name)
}

// List returns all existing workspaces sorted alphabetically.
func (wm *WorkspaceManager) List() ([]WorkspaceInfo, error) {
	if err := os.MkdirAll(wm.baseDir, 0755); err != nil {
		return nil, err
	}

	entries, err := os.ReadDir(wm.baseDir)
	if err != nil {
		return nil, err
	}

	active := wm.Active()
	var list []WorkspaceInfo
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		name := entry.Name()
		dir := filepath.Join(wm.baseDir, name)
		info := WorkspaceInfo{
			Name:   name,
			Path:   dir,
			DBPath: filepath.Join(dir, "falcon.db"),
			Active: name == active,
		}
		if raw, err := os.ReadFile(filepath.Join(dir, "workspace.json")); err == nil {
			var meta WorkspaceInfo
			if json.Unmarshal(raw, &meta) == nil && !meta.CreatedAt.IsZero() {
				info.CreatedAt = meta.CreatedAt
			}
		}
		if info.CreatedAt.IsZero() {
			if fi, err := entry.Info(); err == nil {
				info.CreatedAt = fi.ModTime().UTC()
			}
		}
		list = append(list, info)
	}

	sort.Slice(list, func(i, j int) bool {
		return list[i].Name < list[j].Name
	})
	return list, nil
}

// Delete removes a workspace directory and its isolated database.
func (wm *WorkspaceManager) Delete(name string) error {
	clean, err := ValidateWorkspaceName(name)
	if err != nil {
		return err
	}
	if clean == "default" {
		return fmt.Errorf("cannot delete the built-in 'default' workspace")
	}
	if clean == wm.Active() {
		return fmt.Errorf("cannot delete active workspace %q; switch with 'ws use default' first", clean)
	}

	dir := filepath.Join(wm.baseDir, clean)
	if _, err := os.Stat(dir); os.IsNotExist(err) {
		return fmt.Errorf("workspace %q does not exist", clean)
	}
	return os.RemoveAll(dir)
}
