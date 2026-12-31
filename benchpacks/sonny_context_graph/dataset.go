package main

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math/rand/v2"
	"strings"

	"geodedb.com/geode"
)

const (
	dimensions     = 1024
	defaultSeed    = 20260906
	chunksPerFile  = 30
	symbolsPerFile = 10
	docsPerFile    = 3
)

type shape struct {
	Repos, Files, Symbols, Docs, Chunks              int
	Contains, Calls, DependsOn, Mentions, Supersedes int
}

func topology(size string) (shape, error) {
	var repos, files int
	switch size {
	case "smoke":
		repos, files = 2, 4
	case "small":
		repos, files = 4, 40
	case "medium":
		repos, files = 8, 400
	case "reference":
		repos, files = 8, 4000
	default:
		return shape{}, fmt.Errorf("unknown size %q", size)
	}
	chunks, symbols, docs := files*chunksPerFile, files*symbolsPerFile, files*docsPerFile
	return shape{
		Repos: repos, Files: files, Symbols: symbols, Docs: docs, Chunks: chunks,
		Contains: files + symbols + chunks, Calls: 3 * symbols, DependsOn: 3 * symbols, Mentions: 2 * chunks, Supersedes: 2 * files,
	}, nil
}

// Every document chunk has one unique lowercase word. The test checks the
// result against the known chunk, without using a query as its own answer.
func marker(id int) string {
	b := []byte("kingfisheraaaa")
	for i := len(b) - 1; i >= len(b)-4; i-- {
		b[i] += byte(id % 26)
		id /= 26
	}
	return string(b)
}

func embedding(seed uint64, chunk, version int) geode.Vector {
	r := rand.New(rand.NewPCG(seed+uint64(version), uint64(chunk)))
	v := make(geode.Vector, dimensions)
	for i := range v {
		v[i] = r.Float32()*2 - 1
	}
	return v
}

type batch struct {
	query  string
	params []any
}

// One file per statement keeps memory independent of the scale. The only
// query text generated here is fixed schema plus bounded pattern aliases.
// All content, keys, names and 1024-dimensional vectors use named parameters.
func makeFile(sh shape, seed uint64, file int) batch {
	repo := file % sh.Repos
	var args []any
	bind := func(name string, value any) string {
		args = append(args, sql.Named(name, value))
		return "$" + name
	}
	var patterns []string
	add := func(f string, args ...any) { patterns = append(patterns, fmt.Sprintf(f, args...)) }
	if file < sh.Repos {
		add("(r:Repo {ref:%s,generation:1})", bind("repoKey", int64(repo)))
	}
	add("(f:File {ref:%s,repository:%s,path:%s,generation:1})", bind("fileKey", int64(file)), bind("repo", int64(repo)), bind("filePath", fmt.Sprintf("src/file%d.go", file)))

	for j := range symbolsPerFile {
		id := file*symbolsPerFile + j
		add("(s%d:Symbol {ref:%s,name:%s,kind:'function',generation:1})", j,
			bind(fmt.Sprintf("sid%d", j), int64(id)), bind(fmt.Sprintf("name%d", j), fmt.Sprintf("function%d", id)))
		add("(f)-[:CONTAINS]->(s%d)", j)
	}
	// A directed ring with six possible destinations per source. The
	// shortest route along CALLS to an immediate neighbor has cost 0.125.
	for j := range symbolsPerFile {
		for step := 1; step <= 6; step++ {
			label := "CALLS"
			if step > 3 {
				label = "DEPENDS_ON"
			}
			add("(s%d)-[:%s {w:%.3f}]->(s%d)", j, label, float64(step)/8, (j+step)%symbolsPerFile)
		}
	}
	for d := range docsPerFile {
		id := file*docsPerFile + d
		add("(d%d:Doc {ref:%s,title:%s,generation:%d})", d,
			bind(fmt.Sprintf("doc%d", d), int64(id)), bind(fmt.Sprintf("title%d", d), fmt.Sprintf("Document %d", id)), d+1)
		if d > 0 {
			add("(d%d)-[:SUPERSEDES]->(d%d)", d, d-1)
		}
	}
	for j := range chunksPerFile {
		id := file*chunksPerFile + j
		add("(c%d:Chunk {ref:%s,body:%s,embedding:vectorf32(%s),generation:%d})", j,
			bind(fmt.Sprintf("cid%d", j), int64(id)), bind(fmt.Sprintf("body%d", j), marker(id)+" public interface"),
			bind(fmt.Sprintf("vec%d", j), embedding(seed, id, 1)), j/10+1)
		add("(d%d)-[:CONTAINS]->(c%d)", j/10, j)
		for off := range 2 {
			add("(c%d)-[:MENTIONS]->(s%d)", j, (j+off)%symbolsPerFile)
		}
	}
	return batch{"INSERT " + strings.Join(patterns, ","), args}
}

func (b batch) fingerprint(w io.Writer) error {
	return json.NewEncoder(w).Encode([]any{b.query, b.params})
}

func corpusHash(sh shape, seed uint64) (string, error) {
	h := sha256.New()
	for file := range sh.Files {
		if err := makeFile(sh, seed, file).fingerprint(h); err != nil {
			return "", err
		}
	}
	if err := json.NewEncoder(h).Encode(attachFiles); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

const attachFiles = "MATCH (r:Repo), (f:File) WHERE r.ref = f.repository CREATE (r)-[:CONTAINS]->(f)"
