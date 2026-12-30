// Copyright (c) Privasys. All rights reserved.
// Licensed under the Apache License, Version 2.0.

package extract

import (
	"bytes"
	"fmt"
	"io"

	"github.com/ledongthuc/pdf"
)

const (
	// maxPages bounds the walk over a document's pages.
	maxPages = 5000
	// maxStreams bounds what the streams this package reads may decompress
	// to, over the whole document.
	maxStreams = 96 << 20
)

// readPDF reads the text of every page in order, a form feed between pages.
//
// The parser is github.com/ledongthuc/pdf, BSD-3, pinned in go.mod. It is a
// text extractor and not a renderer: what comes out is the text operators of
// each page's content stream in the order they were written, which is the
// reading order for a document produced from text and an approximation for
// one produced from a layout. A scanned PDF has no text operators and comes
// back empty, which the caller reports as such rather than as a failure.
//
// The parser panics on some malformed inputs rather than returning an error,
// so every call into it runs under a recover. It also reads some streams
// whole and by itself, those of the document's own index above all: what
// bounds those is the process it runs in.
func readPDF(data []byte, max int) (res Result, err error) {
	defer func() {
		if r := recover(); r != nil {
			res, err = Result{}, fmt.Errorf("%w: %v", ErrMalformed, r)
		}
	}()
	r, err := pdf.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return Result{}, fmt.Errorf("%w: %v", ErrMalformed, err)
	}
	w := &writer{max: max}
	left := int64(maxStreams)
	// The page count is read from the file and a crafted one can claim
	// billions; the lookup of a page past the real ones is cheap but not
	// free, so the walk is capped at more pages than any document has text
	// worth reading in one call.
	pages := r.NumPage()
	if pages > maxPages {
		pages = maxPages
	}
	for i := 1; i <= pages && !w.full(); i++ {
		p := r.Page(i)
		if p.V.IsNull() {
			continue
		}
		if !measure(p, &left) {
			if w.b.Len() == 0 {
				return Result{}, ErrTooLarge
			}
			w.truncated = true
			break
		}
		// The page's own fonts: a name means one font here and another on
		// the next page.
		text, err := p.GetPlainText(nil)
		if err != nil {
			return Result{}, fmt.Errorf("%w: page %d: %v", ErrMalformed, i, err)
		}
		if i > 1 {
			w.write("\f")
		}
		w.write(text)
	}
	return w.result(), nil
}

// measure decompresses what reading a page would, keeping nothing, and says
// whether it stays within what is left. A stream compressed twice over is
// refused as it stands: no program writes one, and a few bytes of it are
// gigabytes.
func measure(p pdf.Page, left *int64) bool {
	streams := []pdf.Value{}
	if c := p.V.Key("Contents"); c.Kind() == pdf.Array {
		for i := 0; i < c.Len(); i++ {
			streams = append(streams, c.Index(i))
		}
	} else {
		streams = append(streams, c)
	}
	for _, name := range p.Fonts() {
		streams = append(streams, p.Font(name).V.Key("ToUnicode"))
	}
	for _, s := range streams {
		if s.Kind() != pdf.Stream {
			continue
		}
		if f := s.Key("Filter"); f.Kind() == pdf.Array {
			inflated := 0
			for i := 0; i < f.Len(); i++ {
				if f.Index(i).Name() == "FlateDecode" {
					inflated++
				}
			}
			if inflated > 1 || f.Len() > 3 {
				return false
			}
		}
		n, _ := io.Copy(io.Discard, io.LimitReader(s.Reader(), *left+1))
		if *left -= n; *left < 0 {
			return false
		}
	}
	return true
}
