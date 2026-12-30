// Copyright (c) Privasys. All rights reserved.
// Licensed under the Apache License, Version 2.0.

package extract

import (
	"context"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// What a reader is started with: no environment, no file but its input and
// output, and bounds the kernel holds it to.
func TestAReaderHasNothingOfTheService(t *testing.T) {
	if raceDetector {
		t.Skip("the bounds differ")
	}
	t.Setenv("A_SECRET", "of the service")
	// A file the service was itself started with, open across an exec.
	fd, err := syscall.Open("/etc/hostname", syscall.O_RDONLY, 0)
	if err != nil {
		t.Skip(err)
	}
	defer syscall.Close(fd)

	cmd := exec.CommandContext(context.Background(), os.Args[0], workerArg, KindHTML, "10", "10")
	cmd.Env = []string{}
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	confine(cmd)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Cancel(); _ = in.Close(); _ = cmd.Wait() }()
	// Half the input, so that it is past its limits and waiting.
	if _, err := in.Write([]byte("12345")); err != nil {
		t.Fatal(err)
	}
	proc := "/proc/" + strconv.Itoa(cmd.Process.Pid)
	var limits string
	for range 200 {
		b, _ := os.ReadFile(proc + "/limits")
		if limits = string(b); strings.Contains(limits, "268435456") {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	for _, want := range []string{"Max data size 268435456 268435456", "Max cpu time 15 16", "Max core file size 0 0", "Max file size 0 0", "Max open files 16 16"} {
		if !strings.Contains(strings.Join(strings.Fields(limits), " "), want) {
			t.Errorf("no %q in\n%s", want, limits)
		}
	}
	if b, err := os.ReadFile(proc + "/oom_score_adj"); err != nil || strings.TrimSpace(string(b)) != "1000" {
		t.Errorf("oom_score_adj %q, %v", b, err)
	}
	if env, err := os.ReadFile(proc + "/environ"); err != nil || len(env) != 0 {
		t.Errorf("environment %q, %v", env, err)
	}
	fds, err := os.ReadDir(proc + "/fd")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range fds {
		to, _ := os.Readlink(proc + "/fd/" + f.Name())
		// Go opens its own: a poller, and the processor quota it reads.
		own := strings.HasPrefix(to, "anon_inode:") || strings.HasPrefix(to, "/sys/fs/cgroup/")
		if f.Name() > "2" && !own {
			t.Errorf("descriptor %s is %s", f.Name(), to)
		}
	}
	if pgid, err := syscall.Getpgid(cmd.Process.Pid); err != nil || pgid != cmd.Process.Pid {
		t.Errorf("process group %d, %v", pgid, err)
	}
}
