package audit

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/staturix/staturix-collector/internal/schema"
)

func AppendOutboundLog(logPath string, env *schema.TelemetryEnvelope) error {
	if err := os.MkdirAll(filepath.Dir(logPath), 0o750); err != nil {
		return fmt.Errorf("create audit log dir: %w", err)
	}
	f, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640)
	if err != nil {
		return fmt.Errorf("open audit log: %w", err)
	}
	defer f.Close()

	b, err := json.Marshal(env)
	if err != nil {
		return err
	}
	_, err = f.Write(append(b, '\n'))
	return err
}

func WriteAirGapExport(exportDir string, envelopes []*schema.TelemetryEnvelope) (string, error) {
	if exportDir == "" {
		exportDir = "./exports"
	}
	if err := os.MkdirAll(exportDir, 0o750); err != nil {
		return "", fmt.Errorf("create export dir: %w", err)
	}
	filename := fmt.Sprintf("staturix_posture_export_%s.json", time.Now().UTC().Format("20060102T150405Z"))
	fullPath := filepath.Join(exportDir, filename)

	b, err := json.MarshalIndent(envelopes, "", "  ")
	if err != nil {
		return "", err
	}
	if err := os.WriteFile(fullPath, b, 0o640); err != nil {
		return "", err
	}
	return fullPath, nil
}
