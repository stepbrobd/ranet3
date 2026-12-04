// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"sync"
	"testing"
	"time"
)

type boundedWriter struct {
	bytes.Buffer
	limit int
	fail  error
	calls int
}

func (w *boundedWriter) Write(p []byte) (int, error) {
	w.calls++
	if w.fail != nil && w.calls > 1 {
		return 0, w.fail
	}
	n := min(len(p), w.limit)
	_, _ = w.Buffer.Write(p[:n])
	return n, w.fail
}

func testJournalHandler(w io.Writer) journalHandler {
	line := &journalLine{}
	return journalHandler{slog.NewTextHandler(line, nil), line, new(sync.Mutex), w}
}

func TestJournalHandlerCompletesShortWrites(t *testing.T) {
	w := &boundedWriter{limit: 3}
	h := testJournalHandler(w)
	if err := h.Handle(t.Context(), slog.NewRecord(time.Time{}, slog.LevelError, "first", 0)); err != nil {
		t.Fatal(err)
	}
	if err := h.WithAttrs([]slog.Attr{slog.String("src", "derived")}).Handle(t.Context(), slog.NewRecord(time.Time{}, slog.LevelWarn, "second", 0)); err != nil {
		t.Fatal(err)
	}
	if want := "<3>level=ERROR msg=first\n<4>level=WARN msg=second src=derived\n"; w.String() != want {
		t.Errorf("journal lines = %q, want %q", w.String(), want)
	}
	if w.calls <= 2 {
		t.Errorf("writer took %d calls, want multiple writes per line", w.calls)
	}
}

func TestJournalHandlerFinishesPartialLineBeforeNextPriority(t *testing.T) {
	failure := errors.New("write failed")
	w := &boundedWriter{limit: 5, fail: failure}
	h := testJournalHandler(w)
	ctx := context.Background()
	if err := h.Handle(ctx, slog.NewRecord(time.Time{}, slog.LevelError, "first", 0)); !errors.Is(err, failure) {
		t.Fatalf("first write error = %v, want %v", err, failure)
	}
	if got := w.String(); got != "<3>le" {
		t.Fatalf("partial journal line = %q, want %q", got, "<3>le")
	}
	if err := h.WithGroup("session").Handle(ctx, slog.NewRecord(time.Time{}, slog.LevelWarn, "second", 0)); !errors.Is(err, failure) {
		t.Errorf("write with the first line still incomplete = %v, want %v", err, failure)
	}
	if got := w.String(); got != "<3>le" {
		t.Errorf("journal line after another failure = %q, want no second prefix", got)
	}
	w.fail = nil
	if err := h.WithAttrs([]slog.Attr{slog.String("src", "derived")}).Handle(ctx, slog.NewRecord(time.Time{}, slog.LevelWarn, "second", 0)); err != nil {
		t.Fatal(err)
	}
	if want := "<3>level=ERROR msg=first\n<4>level=WARN msg=second src=derived\n"; w.String() != want {
		t.Errorf("journal lines = %q, want %q", w.String(), want)
	}
}

func TestPrintErrorReportsWriteFailure(t *testing.T) {
	stderr, err := os.CreateTemp(t.TempDir(), "stderr")
	if err != nil {
		t.Fatal(err)
	}
	if err := stderr.Close(); err != nil {
		t.Fatal(err)
	}
	if err := printError(stderr, "", errors.New("refused")); !errors.Is(err, os.ErrClosed) {
		t.Errorf("printError on closed stderr = %v, want closed file error", err)
	}
}
