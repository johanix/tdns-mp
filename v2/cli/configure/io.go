/*
 * Copyright (c) 2026 Johan Stenstam, johani@johani.org
 *
 * Bootstrap-configure library: file I/O primitives.
 *
 * Atomic write with unconditional timestamped backup of any
 * existing file, or for a create-only file an atomic create that
 * never replaces one. Called from the orchestrator only after the
 * user has confirmed a previewed diff.
 *
 * App-level code generally does not call AtomicWrite directly —
 * the orchestrator in run.go does — but ReadFileIfExists and
 * ValidateYAML are useful primitives for apps that need to parse
 * existing configs to seed their interview.
 */
package configure

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"gopkg.in/yaml.v3"
)

// ReadFileIfExists returns the file contents, or ("", nil) if
// the path does not exist. Other errors are returned as-is.
func ReadFileIfExists(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", nil
		}
		return "", fmt.Errorf("read %s: %w", path, err)
	}
	return string(data), nil
}

// ValidateYAML returns nil if the content parses as a YAML
// document. Used as a sanity gate before any atomic write.
func ValidateYAML(content string) error {
	var any interface{}
	return yaml.Unmarshal([]byte(content), &any)
}

// backupPath returns the timestamped backup path for a given
// config file. Format: foo.yaml.bak.2026-04-21T14-03-22.
func backupPath(path string, now time.Time) string {
	stamp := now.UTC().Format("2006-01-02T15-04-05")
	return path + ".bak." + stamp
}

// writeTempFile validates content as YAML and writes it, with mode
// perm, to a new tempfile in path's directory, to be renamed or
// linked into place. Returns the tempfile's name: the caller removes
// it when it is not moved.
func writeTempFile(path, content string, perm os.FileMode) (string, error) {
	if parseErr := ValidateYAML(content); parseErr != nil {
		return "", fmt.Errorf("refuse to write invalid YAML to %s: %w", path, parseErr)
	}

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", fmt.Errorf("mkdir %s: %w", dir, err)
	}

	tmp, err := os.CreateTemp(dir, filepath.Base(path)+".tmp-*")
	if err != nil {
		return "", fmt.Errorf("create tempfile in %s: %w", dir, err)
	}
	fail := func(err error) (string, error) {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
		return "", err
	}
	if _, err := tmp.WriteString(content); err != nil {
		return fail(fmt.Errorf("write tempfile: %w", err))
	}
	if err := tmp.Chmod(perm); err != nil {
		return fail(fmt.Errorf("chmod tempfile: %w", err))
	}
	if err := tmp.Close(); err != nil {
		return fail(fmt.Errorf("close tempfile: %w", err))
	}
	return tmp.Name(), nil
}

// atomicWrite validates `content` as YAML, writes it to a
// tempfile in the same directory, mode perm, then renames into place.
//
// If `path` already exists it is renamed to a timestamped backup
// first. Returns the backup path (empty if no prior file).
func atomicWrite(path, content string, perm os.FileMode) (backup string, err error) {
	tmpName, err := writeTempFile(path, content, perm)
	if err != nil {
		return "", err
	}
	defer func() {
		if err != nil {
			_ = os.Remove(tmpName)
		}
	}()

	if _, statErr := os.Stat(path); statErr == nil {
		backup = backupPath(path, time.Now())
		if err = os.Rename(path, backup); err != nil {
			return "", fmt.Errorf("backup %s → %s: %w", path, backup, err)
		}
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return "", fmt.Errorf("stat %s: %w", path, statErr)
	}

	if err = os.Rename(tmpName, path); err != nil {
		// Best-effort restore of the original file so a failed
		// write does not leave the path empty.
		if backup != "" {
			if restoreErr := os.Rename(backup, path); restoreErr != nil {
				return backup, fmt.Errorf("rename %s → %s: %w (also failed to restore from %s: %v)", tmpName, path, err, backup, restoreErr)
			}
			backup = ""
		}
		return backup, fmt.Errorf("rename %s → %s: %w", tmpName, path, err)
	}
	return backup, nil
}

// createFile writes content to path only if no file is there when
// it writes, and never replaces one: a CreateOnly path that another
// tool created after configure looked (config add, while the
// interview ran) is left as it is. The content goes to a tempfile
// that is then hard-linked into place: link(2) fails when the target
// exists, so the check and the write are one step, and no reader
// sees a partial file. The file has mode perm. Returns false, and no
// error, when the path was there.
func createFile(path, content string, perm os.FileMode) (created bool, err error) {
	tmpName, err := writeTempFile(path, content, perm)
	if err != nil {
		return false, err
	}
	// The tempfile goes either way: once linked, path holds its content.
	defer func() { _ = os.Remove(tmpName) }()
	if err := os.Link(tmpName, path); err != nil {
		if errors.Is(err, fs.ErrExist) {
			return false, nil
		}
		return false, fmt.Errorf("create %s: %w", path, err)
	}
	return true, nil
}
