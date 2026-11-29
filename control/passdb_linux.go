package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"time"

	"golang.org/x/sys/unix"
)

// A private anonymous file supplies smbpasswd records. It supports Samba's
// advisory locks, disappears on exit, and keeps hashes out of argv and disk.
// Provisioning handles only account/configuration state, never shared data.
func importPassdb(records []byte) error {
	fd, err := unix.MemfdCreate("unified-passdb", unix.MFD_CLOEXEC)
	if err != nil {
		return err
	}
	file := os.NewFile(uintptr(fd), "unified-passdb")
	defer file.Close()
	if err = file.Chown(1000, 1000); err != nil {
		return err
	}
	if err = file.Chmod(0600); err != nil {
		return err
	}
	if _, err = file.Write(records); err != nil {
		return err
	}
	if _, err = file.Seek(0, 0); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, "setpriv", "--reuid=1000", "--regid=1000", "--clear-groups", "pdbedit", "-i", "smbpasswd:/proc/self/fd/3")
	command.ExtraFiles = []*os.File{file}
	if err = command.Run(); err != nil {
		return fmt.Errorf("Samba credential import failed: %w", err)
	}
	return nil
}
