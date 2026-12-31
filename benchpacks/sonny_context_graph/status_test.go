package main

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestWorkerExitEvidence(t *testing.T) {
	for _, test := range []struct {
		state      string
		valid, oom bool
		code       int
	}{
		{"false true 137", true, true, 137},
		{"false false 137", true, false, 137},
		{"false false 0", true, false, 0},
		{"true false 0", false, false, 0},
		{"unexpected", false, false, 0},
		{"false true 137 details", false, false, 0},
		{"false false 999", false, false, 0},
		{"false true -1", false, false, 0},
		{"false yes 1", false, false, 0},
	} {
		r := report{}
		original := errors.New("private engine message")
		err := r.withExit(original, test.state)
		if !errors.Is(err, original) || strings.Contains(status(err), "private engine message") {
			t.Fatal("diagnostic replaced or exposed the original error")
		}
		if (r.Exit != nil) != test.valid || test.valid && (r.Exit.Code != test.code || r.Exit.KilledForMemory != test.oom) {
			t.Fatalf("invalid exit evidence for %q", test.state)
		}
		if strings.Contains(status(err), "memory limit") != test.oom {
			t.Fatalf("ambiguous worker failure: %q", test.state)
		}
	}
}

func TestReaderWarmup(t *testing.T) {
	if err := warmupResult(true, nil); err != nil {
		t.Fatal(err)
	}
	if err := warmupResult(false, nil); !errors.Is(err, errWarmupMiss) || !strings.Contains(status(err), "warm-up") {
		t.Fatal("ignored an incorrect result")
	}
	if err := warmupResult(false, context.DeadlineExceeded); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("lost deadline")
	}
}
