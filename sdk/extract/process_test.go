// Copyright (c) Privasys. All rights reserved.
// Licensed under the Apache License, Version 2.0.

package extract

import (
	"archive/zip"
	"bytes"
	"compress/zlib"
	"context"
	"errors"
	"fmt"
	"io"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

func deflate(data []byte) []byte {
	var b bytes.Buffer
	w := zlib.NewWriter(&b)
	_, _ = w.Write(data)
	_ = w.Close()
	return b.Bytes()
}

// compressed is n bytes of one repeated unit, compressed.
func compressed(n int64, unit string) []byte {
	var b bytes.Buffer
	w := zlib.NewWriter(&b)
	block := []byte(strings.Repeat(unit, 1<<20/len(unit)))
	for ; n > 0; n -= int64(len(block)) {
		_, _ = w.Write(block)
	}
	_ = w.Close()
	return b.Bytes()
}

// pdfWith is a one-page PDF whose content stream is given as it is stored.
func pdfWith(filter string, stream []byte, page string) []byte {
	var b bytes.Buffer
	b.WriteString("%PDF-1.4\n")
	objs := []string{
		"<< /Type /Catalog /Pages 2 0 R >>",
		"<< /Type /Pages /Kids [ 3 0 R ] /Count 1 >>",
		"<< /Type /Page /Parent 2 0 R " + page + " /Contents 4 0 R >>",
		fmt.Sprintf("<< /Length %d %s >>\nstream\n%s\nendstream", len(stream), filter, stream),
	}
	var offsets []int
	for i, o := range objs {
		offsets = append(offsets, b.Len())
		fmt.Fprintf(&b, "%d 0 obj\n%s\nendobj\n", i+1, o)
	}
	xref := b.Len()
	fmt.Fprintf(&b, "xref\n0 %d\n0000000000 65535 f \n", len(objs)+1)
	for _, o := range offsets {
		fmt.Fprintf(&b, "%010d 00000 n \n", o)
	}
	fmt.Fprintf(&b, "trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", len(objs)+1, xref)
	return b.Bytes()
}

func bigZip(t *testing.T, name, head, unit, tail string, n int) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, _ := zw.Create("xl/workbook.xml")
	_, _ = io.WriteString(w, `<workbook><sheets><sheet name="A"/></sheets></workbook>`)
	w, _ = zw.Create(name)
	_, _ = io.WriteString(w, head)
	block := strings.Repeat(unit, 1000)
	for range n / 1000 {
		_, _ = io.WriteString(w, block)
	}
	_, _ = io.WriteString(w, tail)
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func readAs(t *testing.T, who, kind string, data []byte) (Result, error) {
	t.Helper()
	s, err := Enter(context.Background(), who)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Leave()
	return s.Text(kind, data, 1<<20)
}

func idle(t *testing.T) {
	t.Helper()
	readersGate.mu.Lock()
	defer readersGate.mu.Unlock()
	if len(readersGate.all) != 0 || len(readersGate.people) != 0 {
		t.Fatalf("slots still held: %d, people %d", len(readersGate.all), len(readersGate.people))
	}
}

// Files made to exhaust or crash whatever opens them. Each ends as a file
// that cannot be read, in time, this process no larger for it, and the next
// file is read as if nothing had happened.
func TestHostileFilesEndTheirReaderAndNothingElse(t *testing.T) {
	prev := maxTime
	maxTime = 6 * time.Second
	defer func() { maxTime = prev }()
	text := "(x) Tj "
	if raceDetector {
		t.Skip("without the bound on memory there is nothing to show")
	}
	const size = 400 << 20
	for name, f := range map[string]struct {
		kind string
		data []byte
	}{
		"a page compressed twice": {KindPDF, pdfWith("/Filter [/FlateDecode /FlateDecode]", deflate(compressed(size, text)), "")},
		"a page of 400 MB":        {KindPDF, pdfWith("/Filter /FlateDecode", compressed(size, text), "")},
		"a deep PDF":              {KindPDF, pdfWith("", []byte(strings.Repeat("[", 20<<20)), "")},
		"a deep page object":      {KindPDF, pdfWith("", []byte("BT ET"), "/Deep "+strings.Repeat("[", 20<<20))},
		"13 million strings":      {KindXlsx, bigZip(t, "xl/sharedStrings.xml", "<sst>", "<si/>", "</sst>", 13_000_000)},
		"a sheet of empty cells":  {KindXlsx, bigZip(t, "xl/worksheets/sheet1.xml", "<sheetData>", "<c/>", "</sheetData>", 15_000_000)},
		"a zip bomb":              {KindXlsx, bigZip(t, "xl/sharedStrings.xml", "<sst>", strings.Repeat(" ", 1000), "</sst>", 200_000)},
	} {
		t.Run(name, func(t *testing.T) {
			start := time.Now()
			r, err := readAs(t, "ada", f.kind, f.data)
			took := time.Since(start).Round(10 * time.Millisecond)
			t.Logf("%d bytes: %v, %d bytes of text, in %v", len(f.data), err, len(r.Text), took)
			if err == nil && !r.Truncated && strings.TrimSpace(strings.TrimPrefix(r.Text, "## A")) != "" {
				t.Fatalf("it was read whole: %d bytes", len(r.Text))
			}
			if took > maxTime+3*time.Second {
				t.Fatalf("it took %v", took)
			}
			idle(t)
			if r, err := readAs(t, "ada", KindHTML, []byte("<p>next</p>")); err != nil || r.Text != "next" {
				t.Fatalf("the next file: %v %v", r, err)
			}
		})
	}
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	t.Logf("this process holds %d MB from the system", m.Sys>>20)
}

func TestAFileThatNeverEndsIsKilledAndItsSlotFreed(t *testing.T) {
	prev := maxTime
	maxTime = 300 * time.Millisecond
	defer func() { maxTime = prev }()
	// A page tree that contains itself.
	loop := bytes.Replace(pdfWith("", []byte("BT ET"), ""), []byte("/Kids [ 3 0 R ] /Count 1"), []byte("/Kids [ 2 0 R ] /Count 9"), 1)
	start := time.Now()
	if _, err := readAs(t, "ada", KindPDF, loop); !errors.Is(err, ErrTooSlow) {
		t.Fatalf("%v", err)
	}
	if took := time.Since(start); took > 3*time.Second {
		t.Fatalf("killed after %v", took)
	}
	idle(t)
}

func TestOnePersonCannotTakeEveryReader(t *testing.T) {
	prev := maxWait
	maxWait = 50 * time.Millisecond
	defer func() { maxWait = prev }()
	ctx := context.Background()
	var held []*Slot
	for i := range readers {
		s, err := Enter(ctx, fmt.Sprint("person ", i))
		if err != nil {
			t.Fatal(err)
		}
		held = append(held, s)
		if i == 0 {
			if _, err := Enter(ctx, "person 0"); !errors.Is(err, ErrBusy) {
				t.Fatalf("a second file at once for one person: %v", err)
			}
		}
	}
	if _, err := Enter(ctx, "one more"); !errors.Is(err, ErrBusy) {
		t.Fatalf("past the readers there are: %v", err)
	}
	for _, s := range held {
		s.Leave()
		s.Leave() // twice is once
	}
	idle(t)

	maxWait = 5 * time.Second
	var wg sync.WaitGroup
	for i := range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s, err := Enter(ctx, fmt.Sprint(i%4))
			if err != nil {
				t.Error(err)
				return
			}
			time.Sleep(time.Millisecond)
			s.Leave()
		}()
	}
	wg.Wait()
	idle(t)
}

// A fetch that never ends is ended by the slot, and its reader is free again.
func TestASlotEndsWhatIsDoneUnderIt(t *testing.T) {
	prev := maxHold
	maxHold = 100 * time.Millisecond
	defer func() { maxHold = prev }()
	s, err := Enter(context.Background(), "ada")
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-s.Context().Done():
	case <-time.After(5 * time.Second):
		t.Fatal("the slot has no end")
	}
	s.Leave()
	idle(t)
}

// The largest ordinary documents still fit in the reader's bounds.
func TestALargeOrdinaryWorkbookIsRead(t *testing.T) {
	if raceDetector {
		t.Skip("it is about the bound on memory")
	}
	var sst, rows strings.Builder
	for i := range 200_000 {
		fmt.Fprintf(&sst, "<si><t>customer number %d of the northern region</t></si>", i)
		fmt.Fprintf(&rows, `<row><c r="A%d" t="s"><v>%d</v></c><c r="B%d"><v>%d.25</v></c></row>`, i+1, i, i+1, i)
	}
	data := zipOf(t, map[string]string{
		"xl/workbook.xml":          `<workbook><sheets><sheet name="A"/></sheets></workbook>`,
		"xl/sharedStrings.xml":     "<sst>" + sst.String() + "</sst>",
		"xl/worksheets/sheet1.xml": "<worksheet><sheetData>" + rows.String() + "</sheetData></worksheet>",
	})
	s, err := Enter(context.Background(), "ada")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Leave()
	r, err := s.Text(KindXlsx, data, MaxText)
	if err != nil || !strings.Contains(r.Text, "customer number 150000 of") {
		t.Fatalf("%d bytes, %v", len(r.Text), err)
	}
}
