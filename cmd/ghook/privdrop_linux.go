//go:build linux

package main

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"

	"github.com/helv-io/ghook/internal/config"
)

func prepareData(cfg *config.Config) error {
	dir := filepath.Dir(cfg.DBPath)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	if os.Geteuid() != 0 {
		return nil
	}
	if err := chownR(dir, cfg.PUID, cfg.PGID); err != nil {
		return err
	}
	return drop(cfg.PUID, cfg.PGID)
}

// chownR gives the data directory to uid:gid. Entries that already belong to
// it are left alone, so a container with only CHOWN, SETUID and SETGID
// capabilities starts cleanly on an existing volume. Symlinks are not followed.
func chownR(root string, uid, gid int) error {
	return filepath.WalkDir(root, func(path string, _ fs.DirEntry, werr error) error {
		info, err := os.Lstat(path)
		if err != nil {
			if path == root {
				return err
			}
			return nil
		}
		owned := false
		if st, ok := info.Sys().(*syscall.Stat_t); ok {
			owned = int(st.Uid) == uid && int(st.Gid) == gid
		}
		if werr != nil {
			// A directory root cannot list (no DAC override) is fine when the
			// dropped user owns it.
			if owned {
				return nil
			}
			return werr
		}
		if owned {
			return nil
		}
		return os.Lchown(path, uid, gid)
	})
}

func drop(uid, gid int) error {
	if err := syscall.Setgroups([]int{}); err != nil {
		return fmt.Errorf("setgroups: %w", err)
	}
	if err := syscall.Setgid(gid); err != nil {
		return fmt.Errorf("setgid: %w", err)
	}
	if err := syscall.Setuid(uid); err != nil {
		return fmt.Errorf("setuid: %w", err)
	}
	if os.Geteuid() != uid || os.Getuid() != uid {
		return fmt.Errorf("still running as uid %d", os.Geteuid())
	}
	if err := syscall.Setuid(0); err == nil {
		return fmt.Errorf("dropped privileges could be regained")
	}
	return nil
}
