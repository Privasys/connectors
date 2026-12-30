// Copyright (c) Privasys. All rights reserved.
// Licensed under the Apache License, Version 2.0.

//go:build !linux

package extract

import "os/exec"

// The service runs on Linux. Elsewhere, on a developer's machine, a file is
// still read in a process of its own, without the kernel's bounds.
func limit() error { return nil }

func confine(*exec.Cmd) {}
