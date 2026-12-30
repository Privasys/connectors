// Copyright (c) Privasys. All rights reserved.
// Licensed under the Apache License, Version 2.0.

package extract

import (
	"os"
	"os/exec"
	"syscall"
)

// limit lowers this process's own bounds, for good, before it has read a
// byte of the file.
func limit() error {
	// Should the machine itself run short, this process goes before the
	// service does. Nothing depends on it.
	_ = os.WriteFile("/proc/self/oom_score_adj", []byte("1000"), 0)
	for _, l := range []struct {
		what       int
		soft, hard uint64
	}{
		// What the process may write to in memory, which is what Go's heap
		// and stacks are. The address space is no measure of it: Go reserves
		// far more than it uses.
		{syscall.RLIMIT_DATA, maxMemory, maxMemory},
		{syscall.RLIMIT_CPU, maxCPU, maxCPU + 1},
		// No file is written, a core dump least of all: it would hold the
		// document.
		{syscall.RLIMIT_CORE, 0, 0},
		{syscall.RLIMIT_FSIZE, 0, 0},
		{syscall.RLIMIT_NOFILE, 16, 16},
	} {
		if raceDetector && l.what == syscall.RLIMIT_DATA {
			continue
		}
		if err := syscall.Setrlimit(l.what, &syscall.Rlimit{Cur: l.soft, Max: l.hard}); err != nil {
			return err
		}
	}
	return nil
}

// Go opens everything close-on-exec. What this process was itself started
// with may not be, so everything is marked before each start.
func closeOnExec() {
	const closeRange, cloexec = 436, 4
	_, _, _ = syscall.Syscall(closeRange, 3, uintptr(^uint32(0)), cloexec)
}

// confine puts the reader in a process group of its own, killed as one.
func confine(cmd *exec.Cmd) {
	closeOnExec()
	cmd.Dir = "/"
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
}
