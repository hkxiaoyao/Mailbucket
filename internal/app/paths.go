package app

import (
	"os"
	"path/filepath"
	"strings"
)

// Anchor operations to an open directory even if a path is replaced after validation.
func confined(base, path string) (*os.Root, string, error) {
	abs, e := filepath.Abs(base)
	if e != nil {
		return nil, "", e
	}
	full, e := filepath.Abs(path)
	if e != nil {
		return nil, "", e
	}
	rel, e := filepath.Rel(abs, full)
	if e != nil || !filepath.IsLocal(rel) || rel == "." {
		return nil, "", os.ErrPermission
	}
	info, e := os.Lstat(abs)
	if e != nil || !info.IsDir() {
		return nil, "", os.ErrPermission
	}
	root, e := os.OpenRoot(abs)
	if e != nil {
		return nil, "", e
	}
	p := ""
	for _, part := range strings.Split(rel, string(os.PathSeparator)) {
		p = filepath.Join(p, part)
		st, e := root.Lstat(p)
		if e != nil || st.Mode()&os.ModeSymlink != 0 || p == rel && !st.Mode().IsRegular() {
			root.Close()
			return nil, "", os.ErrPermission
		}
	}
	return root, rel, nil
}
func openConfined(base, path string) (*os.File, error) {
	root, rel, e := confined(base, path)
	if e != nil {
		return nil, e
	}
	defer root.Close()
	return root.Open(rel)
}
func (a *App) removeArchive(path string) error {
	root, rel, e := confined(a.cfg.HistoryArchiveDir, path)
	if e != nil {
		return e
	}
	defer root.Close()
	return root.Remove(rel)
}
