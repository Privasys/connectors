// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package api

import (
	"os"
	"testing"

	"github.com/Privasys/connectors/sdk/extract"
)

// Documents are read by this program started again, and in a test this
// program is the test.
func TestMain(m *testing.M) {
	if extract.Worker() {
		return
	}
	os.Exit(m.Run())
}
