// Copyright (c) Privasys. All rights reserved.
// Licensed under the Apache License, Version 2.0.

package extract

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log"
	"os"
	"os/exec"
	"runtime"
	"runtime/debug"
	"strconv"
	"sync"
	"time"
)

// A document is read in a process of its own: this program, started again
// for one file, with the file on its input and the text on its output. It has
// no environment and none of the service's files or connections, the kernel
// bounds its memory and its processor time, and it is killed at a deadline.
// Whatever a crafted file does to a parser, it does there: to the service, a
// file that kills its reader is one more file that cannot be read.

var (
	// ErrBusy is every reader taken for longer than a caller should wait.
	ErrBusy = errors.New("this service is reading other files at the moment; try again in a minute")
	// ErrTooSlow is a file that took longer to read than is allowed.
	ErrTooSlow = errors.New("the file took too long to read")
)

const (
	workerArg = "extract-text"

	// MaxInput is the largest file that is read.
	MaxInput = 32 << 20
	// MaxText is the most text one file may give.
	MaxText = 8 << 20

	// readers is how many files are fetched and read at once, for everyone,
	// and perPerson how many of them one person may hold.
	readers   = 3
	perPerson = 1

	// maxMemory is the kernel's bound on one reader's memory, and maxCPU on
	// its processor time, in seconds.
	maxMemory = 256 << 20
	maxCPU    = 15
	maxStack  = 64 << 20
)

// Variables so that a test can shorten them.
var (
	maxWait = 30 * time.Second // for a reader to be free
	maxHold = 90 * time.Second // to fetch a file and read it
	maxTime = 20 * time.Second // to read it
)

// ---------------------------------------------------------------- the reader

// Worker is the reader's side. A program that calls Slot.Text calls it first
// thing in main, before it reads any configuration, and returns if it says
// true: this process was started to read one file, and has done so.
func Worker() bool {
	if len(os.Args) != 5 || os.Args[1] != workerArg {
		return false
	}
	os.Exit(work(os.Args[2], os.Args[3], os.Args[4]))
	return true
}

func work(kind, maxArg, sizeArg string) int {
	if err := limit(); err != nil {
		return 3
	}
	runtime.GOMAXPROCS(1)
	debug.SetMaxStack(maxStack)
	debug.SetMemoryLimit(maxMemory / 4 * 3)
	max, err1 := strconv.Atoi(maxArg)
	size, err2 := strconv.Atoi(sizeArg)
	if err1 != nil || err2 != nil || max <= 0 || max > MaxText || size < 0 || size > MaxInput {
		return 3
	}
	data := make([]byte, size)
	if _, err := io.ReadFull(os.Stdin, data); err != nil {
		return 3
	}
	res, err := text(kind, data, max)
	status := byte('o')
	switch {
	case errors.Is(err, ErrUnsupported):
		status = 'u'
	case errors.Is(err, ErrTooLarge):
		status = 'l'
	case err != nil:
		status = 'm'
	case res.Truncated:
		status = 't'
	}
	if _, err := os.Stdout.Write([]byte{status}); err != nil {
		return 3
	}
	if err == nil {
		if _, err := io.WriteString(os.Stdout, res.Text); err != nil {
			return 3
		}
	}
	return 0
}

// ---------------------------------------------------------------- the service

type gate struct {
	mu     sync.Mutex
	all    chan struct{}
	people map[string]*person
}

type person struct {
	slots chan struct{}
	users int
}

var readersGate = &gate{all: make(chan struct{}, readers), people: map[string]*person{}}

// Slot is the right to fetch one file and read it. It is taken before the
// file is fetched, because the file in memory is a cost of its own.
type Slot struct {
	ctx    context.Context
	cancel context.CancelFunc
	leave  func()
}

// Enter waits for a slot for who, the person the file is read for: one
// person's files can keep that person waiting, and never everyone.
func Enter(ctx context.Context, who string) (*Slot, error) {
	g := readersGate
	g.mu.Lock()
	p := g.people[who]
	if p == nil {
		p = &person{slots: make(chan struct{}, perPerson)}
		g.people[who] = p
	}
	p.users++
	g.mu.Unlock()
	forget := func() {
		g.mu.Lock()
		if p.users--; p.users == 0 {
			delete(g.people, who)
		}
		g.mu.Unlock()
	}
	wait := time.NewTimer(maxWait)
	defer wait.Stop()
	take := func(c chan struct{}) error {
		select {
		case c <- struct{}{}:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		case <-wait.C:
			return ErrBusy
		}
	}
	// The person's own first, so that waiting for it holds nothing of
	// anyone else's.
	if err := take(p.slots); err != nil {
		forget()
		return nil, err
	}
	if err := take(g.all); err != nil {
		<-p.slots
		forget()
		return nil, err
	}
	s := &Slot{leave: sync.OnceFunc(func() {
		<-g.all
		<-p.slots
		forget()
	})}
	s.ctx, s.cancel = context.WithTimeout(ctx, maxHold)
	return s, nil
}

// Context bounds what is done under the slot, the fetch included.
func (s *Slot) Context() context.Context { return s.ctx }

// Leave gives the slot back.
func (s *Slot) Leave() {
	s.cancel()
	s.leave()
}

// Text extracts at most max bytes of text from data according to kind. Text
// that needs no parser is returned as it is; every other kind is read in a
// process of its own.
func (s *Slot) Text(kind string, data []byte, max int) (Result, error) {
	switch kind {
	case KindText, KindMarkdown, KindCSV, KindJSON:
		return text(kind, data, max)
	case KindHTML, KindDocx, KindXlsx, KindPptx, KindPDF:
	default:
		return Result{}, ErrUnsupported
	}
	if len(data) > MaxInput {
		return Result{}, ErrTooLarge
	}
	if max <= 0 || max > MaxText {
		return Result{}, errors.New("the output bound must be positive and within MaxText")
	}
	return run(s.ctx, kind, data, max)
}

func run(ctx context.Context, kind string, data []byte, max int) (Result, error) {
	exe, err := os.Executable()
	if err != nil {
		return Result{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, maxTime)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, workerArg, kind, strconv.Itoa(max), strconv.Itoa(len(data)))
	cmd.Env = []string{} // empty, where nil would hand over the service's own
	cmd.Stdin = bytes.NewReader(data)
	out := &capped{max: max + 1}
	cmd.Stdout = out
	cmd.WaitDelay = 2 * time.Second
	confine(cmd)
	err = cmd.Run()
	var died *exec.ExitError
	switch {
	case ctx.Err() != nil:
		return Result{}, ErrTooSlow
	case err != nil && !errors.As(err, &died):
		log.Printf("extract: the reader could not be started: %v", err)
		return Result{}, ErrBusy
	case err != nil:
		// Never what the reader or the file says: only how it ended.
		log.Printf("extract: a %s file ended its reader: %v", kind, err)
		return Result{}, ErrMalformed
	}
	b := out.b.Bytes()
	if out.over || len(b) == 0 {
		return Result{}, ErrMalformed
	}
	switch b[0] {
	case 'o', 't':
		return Result{Text: string(b[1:]), Truncated: b[0] == 't'}, nil
	case 'u':
		return Result{}, ErrUnsupported
	case 'l':
		return Result{}, ErrTooLarge
	}
	return Result{}, ErrMalformed
}

// capped keeps at most max bytes, and takes the rest without keeping it.
type capped struct {
	b    bytes.Buffer
	max  int
	over bool
}

func (c *capped) Write(p []byte) (int, error) {
	if c.over || c.b.Len()+len(p) > c.max {
		c.over = true
		return len(p), nil
	}
	return c.b.Write(p)
}
