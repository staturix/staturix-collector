package audit

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"github.com/staturix/staturix-collector/internal/schema"
	"os"
	"path/filepath"
	"sort"
	"time"
)

// Queue writes a validated envelope atomically. Content addressing makes retries idempotent.
func Queue(dir string, env *schema.TelemetryEnvelope) (string, error) {
	if err := env.Validate(); err != nil {
		return "", err
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", err
	}
	b, err := json.Marshal(env)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	target := filepath.Join(dir, hex.EncodeToString(sum[:])+".json")
	if _, err := os.Stat(target); err == nil {
		return target, nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", err
	}
	if len(entries) >= 10000 {
		return "", fmt.Errorf("telemetry queue full; operator action required")
	}
	f, err := os.CreateTemp(dir, ".pending-")
	if err != nil {
		return "", err
	}
	name := f.Name()
	defer os.Remove(name)
	if _, err = f.Write(b); err != nil {
		f.Close()
		return "", err
	}
	if err = f.Sync(); err != nil {
		f.Close()
		return "", err
	}
	if err = f.Close(); err != nil {
		return "", err
	}
	if err = os.Rename(name, target); err != nil {
		return "", err
	}
	return target, nil
}
func Pending(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	type pendingItem struct {
		path    string
		modTime time.Time
	}
	var items []pendingItem
	for _, e := range entries {
		if e.IsDir() || filepath.Ext(e.Name()) != ".json" {
			continue
		}
		info, infoErr := e.Info()
		if infoErr != nil {
			continue
		}
		items = append(items, pendingItem{
			path:    filepath.Join(dir, e.Name()),
			modTime: info.ModTime(),
		})
	}
	sort.SliceStable(items, func(i, j int) bool {
		if items[i].modTime.Equal(items[j].modTime) {
			return items[i].path < items[j].path
		}
		return items[i].modTime.Before(items[j].modTime)
	})
	files := make([]string, len(items))
	for i, item := range items {
		files[i] = item.path
	}
	return files, nil
}
func ReadQueued(file string) (*schema.TelemetryEnvelope, error) {
	b, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	var e schema.TelemetryEnvelope
	if err = json.Unmarshal(b, &e); err != nil {
		return nil, err
	}
	// Preserve expired telemetry for explicit operator handling rather than sending forever.
	ts, err := time.Parse(time.RFC3339, e.TimestampUTC)
	if err != nil {
		return nil, err
	}
	if time.Since(ts) > 7*24*time.Hour {
		return nil, fmt.Errorf("queued telemetry older than seven days")
	}
	return &e, e.Validate()
}

// Quarantine retains permanently rejected/expired envelopes for operator review
// outside the send queue, so one malformed item cannot block fresh telemetry.
func Quarantine(file string) error {
	dir := filepath.Join(filepath.Dir(file), "rejected")
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	return os.Rename(file, filepath.Join(dir, filepath.Base(file)))
}
