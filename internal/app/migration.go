package app

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"time"
)

type manifest struct {
	Version int               `json:"version"`
	Files   map[string]string `json:"files"`
}

func offlineApp(dir string) *App {
	p := func(n string) string { return filepath.Join(dir, n) }
	a := &App{cfg: Config{EnvFile: p("mailbucket.env"), KeysFile: p("keys.json"), DomainsFile: p("domains.json"), HealthFile: p("domain_health.json"), StatsFile: p("stats.json"), UsageFile: p("key_usage.json"), WebhooksFile: p("webhooks.json"), WebhookDeliveriesFile: p("webhook_deliveries.json"), SendLogFile: p("send_log.json"), HistoryEventsFile: p("history_events.json"), HistoryStateFile: p("history_state.json"), MailboxHistoryFile: p("mailbox_history.json"), HistorySettingsFile: p("history_settings.json")}}
	a.now = time.Now
	a.fault = func(string) error { return nil }
	return a
}
func (a *App) MigrateForTest(data, backup string, fault func(string) error) error {
	return offline("migrate", data, backup, fault)
}
func Offline(op, data, backup string) error {
	return offline(op, data, backup, nil)
}
func cleanDir(p string) bool {
	info, e := os.Lstat(p)
	if e != nil || !info.IsDir() {
		return false
	}
	real, e := filepath.EvalSymlinks(p)
	return e == nil && real == p
}
func offline(op, data, backup string, fault func(string) error) (err error) {
	data, e := filepath.Abs(data)
	if e != nil || !cleanDir(data) {
		return errors.New("invalid data directory")
	}
	backup, e = filepath.Abs(backup)
	if e != nil || backup == data || strings.HasPrefix(backup, data+"/") || !cleanDir(filepath.Dir(backup)) {
		return errors.New("invalid backup directory")
	}
	lock, e := os.Open(data)
	if e != nil {
		return e
	}
	defer lock.Close()
	if e = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); e != nil {
		return e
	}
	a := offlineApp(data)
	if a.masterKey() == "" {
		return errors.New("mailbucket.env: missing API_KEY")
	}
	if op == "preflight" {
		_, err = a.collect()
		return err
	}
	if fault != nil {
		a.fault = fault
	}
	audit := func(result string) error {
		return a.audit(authContext{master: true}, "offline", op, "state", result, "offline", "")
	}
	var files map[string]json.RawMessage
	if op == "restore" {
		files, e = verifySnapshot(backup)
		if e != nil {
			// A rejected snapshot cannot alter any live file. Audit integrity failures beside it.
			if errors.Is(e, errIntegrity) {
				a = offlineApp(filepath.Dir(backup))
			}
			_ = audit("failure")
			return e
		}
	}
	if fault == nil {
		if e = audit("intent"); e != nil {
			return e
		}
		defer func() {
			result := "success"
			if err != nil {
				result = "failure"
			}
			if e := audit(result); err == nil {
				err = e
			}
		}()
	}
	if op != "restore" {
		resumed := false
		if op == "migrate" {
			if _, statErr := os.Lstat(backup); statErr == nil {
				snapshot, verifyErr := verifySnapshot(backup)
				if verifyErr != nil {
					return verifyErr
				}
				if _, statErr = os.Lstat(a.path(".commit")); statErr == nil {
					// A crash may have left mixed pre- and post-migration files; collect
					// would reject them, so resume from the paired snapshot first.
					var marker map[string]string
					if readJSON(a.path(".commit"), &marker) != nil || marker["snapshot"] != snapshotID(backup) || marker["operation"] != "migrate" {
						return errors.New("incomplete commit: restore paired snapshot")
					}
					files = snapshot
					resumed = true
				} else if !os.IsNotExist(statErr) {
					return statErr
				}
			} else if !os.IsNotExist(statErr) {
				return statErr
			}
		}
		if !resumed {
			files, e = a.collect()
			if e != nil {
				return e
			}
			if e = a.fault("validate"); e != nil {
				return e
			}
			if e = a.fault("backup"); e != nil {
				return e
			}
			if _, e = os.Lstat(backup); os.IsNotExist(e) {
				if e = writeSnapshot(backup, files); e != nil {
					return e
				}
			} else {
				if op != "migrate" {
					return errors.New("backup exists: choose a fresh directory")
				}
				snapshot, verifyErr := verifySnapshot(backup)
				if verifyErr != nil {
					return verifyErr
				}
				var state historyState
				if readJSON(a.cfg.HistoryStateFile, &state) == nil && state.LegacySendMigrated && !legacyKeyValuePresent(a.cfg.KeysFile) {
					return nil
				}
				for n, f := range a.files() {
					if _, e = os.Lstat(f.path); os.IsNotExist(e) {
						continue
					}
					var current, original any
					if strictJSON(files[n], &current) != nil || strictJSON(snapshot[n], &original) != nil || !reflect.DeepEqual(current, original) {
						return errors.New("data changed: choose a fresh backup directory")
					}
				}
			}
		}
		if op == "backup" {
			return nil
		}
	}
	stage, e := os.MkdirTemp(data, ".stage-")
	if e != nil {
		return e
	}
	defer os.RemoveAll(stage)
	for n, b := range files {
		if e = a.fault("write"); e != nil {
			return e
		}
		if e = atomicWriteJSON(filepath.Join(stage, n), b, 0600); e != nil {
			return e
		}
	}
	if e = offlineApp(stage).migrateLegacyHistory(); e != nil {
		return e
	}
	if _, e = offlineApp(stage).collect(); e != nil {
		return e
	}
	if e = a.fault("sync"); e != nil {
		return e
	}
	if e = syncDir(stage); e != nil {
		return e
	}
	if e = a.fault("rename"); e != nil {
		return e
	}
	marker := a.path(".commit")
	if e = atomicWriteJSON(marker, map[string]string{"operation": op, "snapshot": snapshotID(backup)}, 0600); e != nil {
		return e
	}
	if e = syncDir(data); e != nil {
		return e
	}
	for _, n := range sortedMapKeys(files) {
		if e = os.Rename(filepath.Join(stage, n), filepath.Join(data, n)); e != nil {
			return e
		}
		if e = a.fault("commit"); e != nil {
			return e
		}
	}
	if e = syncDir(data); e != nil {
		return e
	}
	if e = os.Remove(marker); e != nil {
		return e
	}
	return syncDir(data)
}

// legacyKeyValuePresent reports whether keys.json still carries plaintext values
// that migration must hash. Parsing avoids matching the word inside other fields.
func legacyKeyValuePresent(path string) bool {
	raw, e := readFile(path)
	if e != nil {
		return false
	}
	var doc struct {
		Keys []map[string]json.RawMessage `json:"keys"`
	}
	if json.Unmarshal(raw, &doc) != nil {
		return false
	}
	for _, k := range doc.Keys {
		if _, ok := k["value"]; ok {
			return true
		}
	}
	return false
}

func syncDir(dir string) error {
	d, e := os.Open(dir)
	if e != nil {
		return e
	}
	defer d.Close()
	return d.Sync()
}
func writeSnapshot(dir string, files map[string]json.RawMessage) error {
	parent := filepath.Dir(dir)
	stage, e := os.MkdirTemp(parent, ".snapshot-")
	if e != nil {
		return e
	}
	defer os.RemoveAll(stage)
	m := manifest{1, map[string]string{}}
	for n, b := range files {
		path := filepath.Join(stage, n)
		if e = atomicWriteJSON(path, b, 0600); e != nil {
			return e
		}
		raw, e := readFile(path)
		if e != nil {
			return e
		}
		m.Files[n] = hashOf(string(raw))
	}
	if e = atomicWriteJSON(filepath.Join(stage, "manifest.json"), m, 0600); e != nil {
		return e
	}
	if _, e = verifySnapshot(stage); e != nil {
		return e
	}
	if e = syncDir(stage); e != nil {
		return e
	}
	if e = os.Rename(stage, dir); e != nil {
		return e
	}
	return syncDir(parent)
}

var errIntegrity = errors.New("snapshot integrity check failed")

func verifySnapshot(dir string) (map[string]json.RawMessage, error) {
	if !cleanDir(dir) {
		return nil, errIntegrity
	}
	var m manifest
	if readJSON(filepath.Join(dir, "manifest.json"), &m) != nil || m.Version != 1 {
		return nil, errors.New("invalid manifest.json")
	}
	a := offlineApp(dir)
	expected := a.files()
	if len(m.Files) != len(expected) {
		return nil, errIntegrity
	}
	for n, f := range expected {
		raw, e := readFile(f.path)
		if e != nil || hashOf(string(raw)) != m.Files[n] {
			return nil, fmt.Errorf("%s: %w", n, errIntegrity)
		}
	}
	return a.collect()
}

func snapshotID(dir string) string {
	b, _ := readFile(filepath.Join(dir, "manifest.json"))
	return hashOf(string(b))
}
