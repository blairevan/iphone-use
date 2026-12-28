package main

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// TestPrivateLogRejectsUnsafeTargets proves refusal never changes a sentinel.
func TestPrivateLogRejectsUnsafeTargets(t *testing.T) {
	for _, kind := range []string{"symlink", "hardlink", "public", "fifo"} {
		t.Run(kind, func(t *testing.T) {
			dir := privateLogFixture(t)
			log := filepath.Join(dir, "tsnet.log")
			sentinel := filepath.Join(dir, "sentinel")
			if err := os.WriteFile(sentinel, []byte("user data"), 0o600); err != nil {
				t.Fatal(err)
			}
			var err error
			switch kind {
			case "symlink":
				err = os.Symlink(sentinel, log)
			case "hardlink":
				err = os.Link(sentinel, log)
			case "public":
				err = os.WriteFile(log, []byte("public log"), 0o644)
			case "fifo":
				err = syscall.Mkfifo(log, 0o600)
			}
			if err != nil {
				t.Fatal(err)
			}
			if file, err := openPrivateLog(log); err == nil {
				file.Close()
				t.Fatal("unsafe log accepted")
			}
			bytes, err := os.ReadFile(sentinel)
			if err != nil || string(bytes) != "user data" {
				t.Fatal("sentinel changed", err)
			}
			if kind == "public" {
				bytes, err = os.ReadFile(log)
				if err != nil || string(bytes) != "public log" {
					t.Fatal("public file changed")
				}
			}
		})
	}
}

// TestPrivateLogNormalFileStillTruncates keeps the intended log rotation contract.
func TestPrivateLogNormalFileStillTruncates(t *testing.T) {
	dir := privateLogFixture(t)
	path := filepath.Join(dir, "tsnet.log")
	if err := os.WriteFile(path, []byte("old log"), 0o600); err != nil {
		t.Fatal(err)
	}
	file, err := openPrivateLog(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.WriteString("new log"); err != nil {
		t.Fatal(err)
	}
	file.Close()
	bytes, err := os.ReadFile(path)
	if err != nil || string(bytes) != "new log" {
		t.Fatal("rotation failed", err)
	}
}

// TestPrivateLogRejectsSymlinkDirectory never follows a redirected state directory.
func TestPrivateLogRejectsSymlinkDirectory(t *testing.T) {
	dir := privateLogFixture(t)
	actual := filepath.Join(dir, "actual")
	if err := os.Mkdir(actual, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "linked")
	if err := os.Symlink(actual, link); err != nil {
		t.Fatal(err)
	}
	if file, err := openPrivateLog(filepath.Join(link, "tsnet.log")); err == nil {
		file.Close()
		t.Fatal("symlink directory accepted")
	}
}

// privateLogFixture explicitly satisfies the production private-directory contract.
func privateLogFixture(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}
