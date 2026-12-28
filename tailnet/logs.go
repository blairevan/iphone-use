package main

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// privateLogDirectory refuses symlink components and writable ancestors before
// creating a private leaf. Only macOS's root-owned /var and /tmp aliases are allowed.
func privateLogDirectory(dir string) error {
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
		return fmt.Errorf("log directory must be absolute and canonical")
	}
	for current := dir; ; current = filepath.Dir(current) {
		info, err := os.Lstat(current)
		if err != nil && !os.IsNotExist(err) {
			return err
		}
		if err == nil {
			stat, ok := info.Sys().(*syscall.Stat_t)
			if !ok {
				return fmt.Errorf("log directory ownership unavailable")
			}
			if info.Mode()&os.ModeSymlink != 0 {
				target, readErr := filepath.EvalSymlinks(current)
				alias := stat.Uid == 0 && ((current == "/var" && target == "/private/var") || (current == "/tmp" && target == "/private/tmp"))
				if readErr != nil || !alias {
					return fmt.Errorf("symlink in log directory")
				}
			} else if !info.IsDir() || (info.Mode().Perm()&0o022 != 0 && !(stat.Uid == 0 && info.Mode()&os.ModeSticky != 0)) {
				return fmt.Errorf("unprotected log directory ancestor")
			}
		}
		if current == filepath.Dir(current) {
			break
		}
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.IsDir() || stat.Uid != uint32(os.Geteuid()) || info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("log directory must be owned and private")
	}
	return nil
}

// openPrivateLog validates a no-follow descriptor before truncating any bytes.
// Existing symlinks, hard links, non-regular files and permissive modes are refused.
func openPrivateLog(path string) (*os.File, error) {
	if err := privateLogDirectory(filepath.Dir(path)); err != nil {
		return nil, err
	}
	fd, err := syscall.Open(path, syscall.O_CREAT|syscall.O_WRONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0o600)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), path)
	fail := func(reason error) (*os.File, error) { file.Close(); return nil, reason }
	info, err := file.Stat()
	if err != nil {
		return fail(err)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() || stat.Uid != uint32(os.Geteuid()) || stat.Nlink != 1 || info.Mode().Perm()&0o077 != 0 {
		return fail(fmt.Errorf("log must be a private owned single-link regular file"))
	}
	if err := file.Truncate(0); err != nil {
		return fail(err)
	}
	return file, nil
}
