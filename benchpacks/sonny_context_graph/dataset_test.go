package main

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"geodedb.com/geode"
)

func TestTopology(t *testing.T) {
	sh, err := topology("reference")
	if err != nil {
		t.Fatal(err)
	}
	want := shape{Repos: 8, Files: 4000, Symbols: 40000, Docs: 12000, Chunks: 120000,
		Contains: 164000, Calls: 120000, DependsOn: 120000, Mentions: 240000, Supersedes: 8000}
	if sh != want || sh.nodes() != 176008 || sh.edges() != 652000 {
		t.Fatalf("reference counts changed: %+v", sh)
	}
	words := make(map[string]bool, sh.Chunks)
	for id := range sh.Chunks {
		term := marker(id)
		if words[term] {
			t.Fatal("duplicate search term")
		}
		words[term] = true
	}
}

func TestFilePatterns(t *testing.T) {
	sh, err := topology("smoke")
	if err != nil {
		t.Fatal(err)
	}
	total := 0
	for i := range sh.Files {
		b := makeFile(sh, defaultSeed, i)
		if i < sh.Repos {
			total++
		}
		if (i < sh.Repos) != strings.Contains(b.query, ":Repo ") {
			t.Fatalf("unexpected root for file %d", i)
		}
		for label, count := range map[string]int{
			":File ": 1, ":Symbol ": 10, ":Chunk ": 30, ":Doc ": 3,
			":CONTAINS]": 40, ":CALLS ": 30, ":DEPENDS_ON ": 30, ":MENTIONS]": 60, ":SUPERSEDES]": 2,
		} {
			if n := strings.Count(b.query, label); n != count {
				t.Fatalf("%s got %d, want %d", label, n, count)
			}
			total += count
		}
		names := make(map[string]bool)
		vectors := 0
		for _, param := range b.params {
			arg := param.(sql.NamedArg)
			if names[arg.Name] || !strings.Contains(b.query, "$"+arg.Name) {
				t.Fatalf("duplicate or unused %q", arg.Name)
			}
			names[arg.Name] = true
			if v, ok := arg.Value.(geode.Vector); ok {
				if len(v) != dimensions {
					t.Fatal("incorrect dimension")
				}
				vectors++
			}
		}
		if vectors != chunksPerFile || strings.Count(b.query, "$") != len(names) {
			t.Fatal("binding or dimension count")
		}
	}
	if total+sh.Files != sh.nodes()+sh.edges() {
		t.Fatal("pattern totals differ from expected shape")
	}
}

func TestReproducible(t *testing.T) {
	sh, err := topology("smoke")
	if err != nil {
		t.Fatal(err)
	}
	hash := func(seed uint64) string {
		h, err := corpusHash(sh, seed)
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	if a, b := hash(defaultSeed), hash(defaultSeed); len(a) != 64 || a != b || a == hash(defaultSeed+1) {
		t.Fatal("inconsistent input hash")
	}
	v := embedding(defaultSeed, 0, 1)
	if slices.Equal(v, embedding(defaultSeed, 0, 2)) || slices.Equal(v, embedding(defaultSeed, 1, 1)) {
		t.Fatal("identical embedding for a different chunk or generation")
	}
}

func TestInvalidInputs(t *testing.T) {
	valid := config{Size: "smoke", Rounds: 4, Readers: 2, RefreshEvery: 10, Batch: 1}
	if _, err := valid.validate(); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*config){
		func(c *config) { c.Size = "huge" }, func(c *config) { c.Readers = 0 },
		func(c *config) { c.Readers = c.Rounds + 1 }, func(c *config) { c.Rounds = 4097 },
		func(c *config) { c.RefreshEvery = 0 }, func(c *config) { c.Batch = 257 }, func(c *config) { c.Batch = 0 },
	} {
		bad := valid
		change(&bad)
		if _, err := bad.validate(); err == nil {
			t.Fatal("invalid workload accepted")
		}
	}
	for _, name := range []string{"", "latest", "sha256:abc", "server@sha256:" + strings.Repeat("a", 64)} {
		t.Setenv("GEODE_BENCH_IMAGE_ID", name)
		var out bytes.Buffer
		if err := execute(context.Background(), valid, &out); err == nil || out.Len() != 0 {
			t.Fatalf("accepted %q", name)
		}
	}
}

func TestMeasuredSamples(t *testing.T) {
	got := summarize(2, 3, []time.Duration{5 * time.Millisecond, time.Millisecond, 2 * time.Millisecond, 4 * time.Millisecond}, 2*time.Second)
	if got.Recall != 0.75 || got.P50 != 2 || got.P95 != 5 || got.P99 != 5 || got.PerSecond != 2 || got.Queries != 4 || got.Readers != 2 {
		t.Fatalf("summary: %+v", got)
	}
}

func TestManifest(t *testing.T) {
	h, err := sourceHash()
	if err != nil || len(h) != 64 {
		t.Fatalf("missing runner hash: %v", err)
	}
	if h2, err := sourceHash(); err != nil || h != h2 {
		t.Fatal("unstable runner hash")
	}
	version := clientVersion()
	if !strings.HasPrefix(version, "geodedb.com/geode v") || !strings.HasSuffix(version, " over QUIC") {
		t.Fatalf("unqualified client %q", version)
	}
}

func TestFailureMessage(t *testing.T) {
	for _, err := range []error{context.Canceled, context.DeadlineExceeded, fmt.Errorf("internal query: %w", context.DeadlineExceeded), errors.New("internal query")} {
		if text := status(err); text == "" || strings.Contains(text, "internal query") {
			t.Fatal("unsafe error")
		}
	}
}

func TestInterruptedCreation(t *testing.T) {
	id := strings.Repeat("1", 64)
	img := "sha256:" + strings.Repeat("2", 64)
	valid := id + " " + img + " scope created"
	if got, ok := ownedCreation(valid, "scope", img); !ok || got != id {
		t.Fatal("did not recognize created container")
	}
	for _, row := range []string{"", valid + " extra", strings.Replace(valid, "scope", "other", 1), strings.Replace(valid, "created", "running", 1), strings.Replace(valid, img, "sha256:other", 1), strings.Replace(valid, id, "broken", 1)} {
		if _, ok := ownedCreation(row, "scope", img); ok {
			t.Fatal("accepted another container")
		}
	}
}
