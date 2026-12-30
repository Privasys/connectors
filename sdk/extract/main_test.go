// Copyright (c) Privasys. All rights reserved.
// Licensed under the Apache License, Version 2.0.

package extract

import (
	"os"
	"testing"
)

// Documents are read by this program started again, and in a test this
// program is the test.
func TestMain(m *testing.M) {
	if Worker() {
		return
	}
	os.Exit(m.Run())
}
