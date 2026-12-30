package app

import (
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const backupSettingsFileName = "backup_settings.json"

// BackupSettings controls scheduled state snapshots reusing the manifest backup mechanism.
type BackupSettings struct {
	Enabled        bool   `json:"enabled"`
	IntervalHours  int    `json:"interval_hours"`
	RetainCount    int    `json:"retain_count"`
	TargetDir      string `json:"target_dir"`
	LastBackupAt   string `json:"last_backup_at,omitempty"`
	LastBackupPath string `json:"last_backup_path,omitempty"`
	LastError      string `json:"last_error,omitempty"`
}

func (a *App) backupSettingsPath() string {
	return a.path(backupSettingsFileName)
}

func (a *App) defaultBackupSettings() BackupSettings {
	return BackupSettings{
		Enabled:       false,
		IntervalHours: 24,
		RetainCount:   7,
		TargetDir:     filepath.Join(filepath.Dir(a.cfg.KeysFile), "backups"),
	}
}

func (a *App) loadBackupSettings() BackupSettings {
	s := a.defaultBackupSettings()
	var saved BackupSettings
	if err := readJSON(a.backupSettingsPath(), &saved); err != nil {
		return s
	}
	s.Enabled = saved.Enabled
	if saved.IntervalHours >= 1 && saved.IntervalHours <= 720 {
		s.IntervalHours = saved.IntervalHours
	}
	if saved.RetainCount >= 1 && saved.RetainCount <= 100 {
		s.RetainCount = saved.RetainCount
	}
	if strings.TrimSpace(saved.TargetDir) != "" {
		s.TargetDir = filepath.Clean(strings.TrimSpace(saved.TargetDir))
	}
	s.LastBackupAt = saved.LastBackupAt
	s.LastBackupPath = saved.LastBackupPath
	s.LastError = saved.LastError
	return s
}

func (a *App) saveBackupSettings(s BackupSettings) error {
	return atomicWriteJSON(a.backupSettingsPath(), s, 0o600)
}

func (a *App) validBackupTargetDir(dir string) (string, error) {
	dir = strings.TrimSpace(dir)
	if dir == "" || strings.ContainsRune(dir, '\x00') {
		return "", errors.New("目标目录不能为空")
	}
	cleaned := filepath.Clean(dir)
	if cleaned == "/" || cleaned == "." {
		return "", errors.New("目标目录不安全")
	}
	absTarget, err := filepath.Abs(cleaned)
	if err != nil {
		return "", errors.New("无效的目标目录")
	}
	absData, err := filepath.Abs(filepath.Dir(a.cfg.KeysFile))
	if err == nil && absTarget == absData {
		return "", errors.New("目标目录不能与数据根目录相同")
	}
	return cleaned, nil
}

func (a *App) listBackupSnapshots(targetDir string) []string {
	entries, err := os.ReadDir(targetDir)
	if err != nil {
		return []string{}
	}
	out := make([]string, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() && strings.HasPrefix(entry.Name(), "backup-") {
			out = append(out, entry.Name())
		}
	}
	sort.Sort(sort.Reverse(sort.StringSlice(out)))
	return out
}

// RunBackupNow creates a validated state snapshot in settings.TargetDir and prunes old snapshots.
// Cloudflare tokens are migrated to enc="v1" before snapshotting so backups never hold plaintext tokens.
func (a *App) runBackupSnapshot(settings *BackupSettings) (string, error) {
	a.backupMu.Lock()
	defer a.backupMu.Unlock()

	targetDir, err := a.validBackupTargetDir(settings.TargetDir)
	if err != nil {
		return "", err
	}
	if err := a.migrateCloudflareTokens(); err != nil {
		return "", err
	}
	files, err := a.collect()
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(targetDir, 0o700); err != nil {
		return "", err
	}
	name := "backup-" + a.now().UTC().Format("20060102-150405") + "-" + randomHex(3)
	snapDir := filepath.Join(targetDir, name)
	if err := os.Mkdir(snapDir, 0o700); err != nil {
		return "", err
	}
	hashes := make(map[string]string, len(files))
	for fname, raw := range files {
		if err := atomicWriteJSON(filepath.Join(snapDir, fname), raw, 0o600); err != nil {
			_ = os.RemoveAll(snapDir)
			return "", err
		}
		written, err := readFile(filepath.Join(snapDir, fname))
		if err != nil {
			_ = os.RemoveAll(snapDir)
			return "", err
		}
		hashes[fname] = hashOf(string(written))
	}
	if err := atomicWriteJSON(filepath.Join(snapDir, "manifest.json"), manifest{Version: 1, Files: hashes}, 0o600); err != nil {
		_ = os.RemoveAll(snapDir)
		return "", err
	}
	// Include optional state files in an auxiliary folder so core manifest remains 100% compatible with offline restore.
	auxDir := filepath.Join(snapDir, "extra")
	for _, extraName := range []string{cloudflareAccountsFile, domainStatsFileName, addressMetaFileName} {
		raw, readErr := readFile(a.path(extraName))
		if os.IsNotExist(readErr) {
			continue
		}
		if readErr != nil {
			_ = os.RemoveAll(snapDir)
			return "", readErr
		}
		if extraName == cloudflareAccountsFile {
			var checkDoc storedCloudflareDocument
			if json.Unmarshal(raw, &checkDoc) != nil {
				_ = os.RemoveAll(snapDir)
				return "", errors.New("invalid cloudflare.json during backup")
			}
			for _, acc := range checkDoc.Accounts {
				if acc.LegacyToken != "" {
					_ = os.RemoveAll(snapDir)
					return "", errors.New("refusing to backup plaintext cloudflare token")
				}
			}
		}
		if err := os.MkdirAll(auxDir, 0o700); err != nil {
			_ = os.RemoveAll(snapDir)
			return "", err
		}
		if err := os.WriteFile(filepath.Join(auxDir, extraName), raw, 0o600); err != nil {
			_ = os.RemoveAll(snapDir)
			return "", err
		}
	}

	// Prune old snapshots beyond RetainCount.
	snaps := a.listBackupSnapshots(targetDir)
	retain := settings.RetainCount
	if retain < 1 {
		retain = 1
	}
	for i := retain; i < len(snaps); i++ {
		_ = os.RemoveAll(filepath.Join(targetDir, snaps[i]))
	}

	settings.LastBackupAt = a.now().UTC().Format(time.RFC3339)
	settings.LastBackupPath = snapDir
	settings.LastError = ""
	_ = a.saveBackupSettings(*settings)
	return snapDir, nil
}

func (a *App) maybeRunScheduledBackup() {
	s := a.loadBackupSettings()
	if !s.Enabled {
		return
	}
	if s.LastBackupAt != "" {
		if last, err := time.Parse(time.RFC3339, s.LastBackupAt); err == nil {
			if a.now().UTC().Sub(last) < time.Duration(s.IntervalHours)*time.Hour {
				return
			}
		}
	}
	if _, err := a.runBackupSnapshot(&s); err != nil {
		s.LastError = err.Error()
		_ = a.saveBackupSettings(s)
	}
}

func (a *App) backupSettingsGetHTTP(w http.ResponseWriter, r *http.Request) {
	if !a.requireMaster(w, r, false) {
		return
	}
	s := a.loadBackupSettings()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true,
		"data": map[string]any{
			"settings":  s,
			"snapshots": a.listBackupSnapshots(s.TargetDir),
		},
	})
}

func (a *App) backupSettingsPutHTTP(w http.ResponseWriter, r *http.Request) {
	if !a.requireMaster(w, r, false) {
		return
	}
	var body map[string]any
	if err := decodeJSONBody(r.Body, &body); err != nil {
		problem(w, http.StatusBadRequest, "bad_request", "请求体 JSON 格式无效")
		return
	}
	s := a.loadBackupSettings()
	if v, ok := body["enabled"]; ok {
		b, isBool := v.(bool)
		if !isBool {
			problem(w, http.StatusBadRequest, "bad_request", "enabled 必须是布尔值")
			return
		}
		s.Enabled = b
	}
	if v, ok := body["interval_hours"]; ok {
		n := int(number(v))
		if n < 1 || n > 720 {
			problem(w, http.StatusBadRequest, "bad_request", "interval_hours 须在 1-720 小时之间")
			return
		}
		s.IntervalHours = n
	}
	if v, ok := body["retain_count"]; ok {
		n := int(number(v))
		if n < 1 || n > 100 {
			problem(w, http.StatusBadRequest, "bad_request", "retain_count 须在 1-100 之间")
			return
		}
		s.RetainCount = n
	}
	if v, ok := body["target_dir"]; ok {
		dir, err := a.validBackupTargetDir(text(v))
		if err != nil {
			problem(w, http.StatusBadRequest, "bad_request", err.Error())
			return
		}
		s.TargetDir = dir
	}
	if err := a.saveBackupSettings(s); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "保存备份设置失败"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true,
		"data": map[string]any{
			"settings":  s,
			"snapshots": a.listBackupSnapshots(s.TargetDir),
		},
	})
}

func (a *App) backupRunHTTP(w http.ResponseWriter, r *http.Request) {
	if !a.requireMaster(w, r, false) {
		return
	}
	s := a.loadBackupSettings()
	snapDir, err := a.runBackupSnapshot(&s)
	if err != nil {
		s.LastError = err.Error()
		_ = a.saveBackupSettings(s)
		problem(w, http.StatusInternalServerError, "backup_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true,
		"data": map[string]any{
			"path":      snapDir,
			"settings":  s,
			"snapshots": a.listBackupSnapshots(s.TargetDir),
		},
	})
}
