// Copyright 2026 The Trustcore Authors
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package service

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/bazylhorsey/trustcore-open/hosttools"
	"github.com/bazylhorsey/trustcore-open/logstore"
)

// Init creates a state directory: a new signing key, its public half, a
// token for MCP clients and a configuration to edit. It refuses to touch a
// directory that already holds a key or a configuration.
func Init(dir, origin string) error {
	if origin == "" {
		return errors.New("a name for this machine's log is required, for example analysis-01.example.com/activity")
	}
	// Other accounts may pass through the directory to reach a socket they
	// have been given, and nothing else: they cannot list it, and every file
	// in it that matters is readable by its owner only.
	if err := os.MkdirAll(dir, 0o711); err != nil {
		return err
	}
	for _, name := range []string{ConfigFile, KeyFile, PublicFile} {
		if _, err := os.Lstat(filepath.Join(dir, name)); err == nil {
			return fmt.Errorf("%s already holds %s; nothing was changed", dir, name)
		}
	}
	private, public, err := logstore.GenerateKey(origin)
	if err != nil {
		return err
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return err
	}
	cfg := Config{Origin: origin, Folders: []hosttools.Folder{}, Queues: []hosttools.Queue{}}
	text, _ := json.MarshalIndent(cfg, "", "  ")
	for _, f := range []struct {
		name string
		data string
		mode os.FileMode
	}{
		{KeyFile, private + "\n", 0o600},
		{PublicFile, public + "\n", 0o644},
		{TokenFile, hex.EncodeToString(raw) + "\n", 0o600},
		{ConfigFile, string(text) + "\n", 0o600},
	} {
		if err := os.WriteFile(filepath.Join(dir, f.name), []byte(f.data), f.mode); err != nil {
			return err
		}
	}
	return nil
}

// loadKey returns the log's private key: from the key command when one is
// configured, otherwise from signing.key, which must not be readable by
// anyone but its owner.
func loadKey(ctx context.Context, dir string, cfg Config) (string, error) {
	if len(cfg.KeyCommand) > 0 {
		cmd := exec.CommandContext(ctx, cfg.KeyCommand[0], cfg.KeyCommand[1:]...)
		cmd.Stderr = os.Stderr
		out, err := cmd.Output()
		if err != nil {
			return "", fmt.Errorf("the key command failed: %w", err)
		}
		return strings.TrimSpace(string(out)), nil
	}
	path := filepath.Join(dir, KeyFile)
	info, err := os.Stat(path)
	if err != nil {
		return "", fmt.Errorf("no signing key: %w (run \"trustcore-broker init\" first)", err)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return "", fmt.Errorf("%s is readable by other accounts; restrict it with chmod 600", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(data)), nil
}
