// Copyright (c) Privasys. All rights reserved.
// Licensed under the Apache License, Version 2.0.

//go:build race

package extract

// raceDetector is a test build: the detector's own memory is far past what a
// reader may have, so that one bound is left out of it.
const raceDetector = true
