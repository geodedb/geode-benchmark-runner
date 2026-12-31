package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"time"
)

type phase struct {
	Items        int     `json:"items"`
	Milliseconds float64 `json:"elapsed_ms"`
	Rate         float64 `json:"items_per_second"`
}

func (record *report) measure(name string, n int, fn func() error) error {
	record.step(name)
	start := time.Now()
	if err := fn(); err != nil {
		return err
	}
	took := time.Since(start)
	record.Build[name] = phase{n, ms(took), float64(n) / took.Seconds()}
	return nil
}

func (sh shape) nodes() int { return sh.Repos + sh.Files + sh.Symbols + sh.Docs + sh.Chunks }
func (sh shape) edges() int {
	return sh.Contains + sh.Calls + sh.DependsOn + sh.Mentions + sh.Supersedes
}

var errShapeCount = errors.New("graph count differs from expected workload")
var errMissingCount = errors.New("missing graph count")

type countCheck struct {
	Expected     int     `json:"expected"`
	Actual       *int    `json:"actual,omitempty"`
	Milliseconds float64 `json:"elapsed_ms"`
}

func (r *report) verify(ctx context.Context, db *sql.DB) error {
	return r.checkShape(func(pattern string) (int, error) {
		var count int
		err := db.QueryRowContext(ctx, "MATCH "+pattern+" RETURN count(n)").Scan(&count)
		return count, err
	})
}

func (r *report) checkShape(read func(string) (int, error)) error {
	sh, phase := r.Shape, r.Stage
	if r.Counts == nil {
		r.Counts = make(map[string]countCheck)
	}
	for _, check := range []struct {
		name, pattern string
		expect        int
	}{
		{"repo", "(n:Repo)", sh.Repos}, {"file", "(n:File)", sh.Files}, {"symbol", "(n:Symbol)", sh.Symbols},
		{"doc", "(n:Doc)", sh.Docs}, {"chunk", "(n:Chunk)", sh.Chunks},
		{"contains", "()-[n:CONTAINS]->()", sh.Contains}, {"calls", "()-[n:CALLS]->()", sh.Calls},
		{"depends_on", "()-[n:DEPENDS_ON]->()", sh.DependsOn}, {"mentions", "()-[n:MENTIONS]->()", sh.Mentions},
		{"supersedes", "()-[n:SUPERSEDES]->()", sh.Supersedes},
	} {
		key := phase + "_" + check.name
		r.step(key)
		start := time.Now()
		count, err := read(check.pattern)
		evidence := countCheck{Expected: check.expect, Milliseconds: ms(time.Since(start))}
		if err == nil {
			evidence.Actual = &count
		}
		r.Counts[key] = evidence
		if errors.Is(err, sql.ErrNoRows) {
			return errMissingCount
		}
		if err != nil {
			return err
		}
		if count != check.expect {
			return errShapeCount
		}
	}
	return nil
}

func (r *report) load(ctx context.Context, s *server) ([]probe, error) {
	w, err := s.pool(true, false, 1)
	if err != nil {
		return nil, err
	}
	defer func() { _ = w.Close() }()
	sh, c := r.Shape, r.Config
	if err := r.measure("ingest", sh.nodes()+sh.edges(), func() error {
		for i := range sh.Files {
			b := makeFile(sh, c.Seed, i)
			if _, err := w.ExecContext(ctx, b.query, b.params...); err != nil {
				return err
			}
			r.FilesIngested++
		}
		_, err := w.ExecContext(ctx, attachFiles)
		return err
	}); err != nil {
		return nil, err
	}
	for _, idx := range []struct{ name, ddl string }{
		{"ref_index", "CREATE INDEX stable_ref FOR (n:Chunk) ON (n.ref)"},
		{"text_index", "CREATE INDEX bodies FOR (n:Chunk) ON (n.body) USING fulltext"},
		{"vector_index", "CREATE INDEX vectors ON Chunk (embedding) USING vector WITH (metric = 'cosine')"},
	} {
		if err := r.measure(idx.name, sh.Chunks, func() error { _, e := w.ExecContext(ctx, idx.ddl); return e }); err != nil {
			return nil, err
		}
	}
	// Index creation and scheduled maintenance are separate jobs. Close
	// the index writer and include each maintenance connection in elapsed
	// time. A failed mutation or indeterminate commit is never replayed.
	if err := w.Close(); err != nil {
		return nil, err
	}
	if err := r.proveBuild(ctx, s); err != nil {
		return nil, err
	}
	if err := r.measure("reembed", (sh.Chunks-1)/c.RefreshEvery+1, func() error {
		for i := 0; i < sh.Chunks; {
			step := min(c.Batch, 1+(sh.Chunks-i-1)/c.RefreshEvery)
			if err := r.maintenance(ctx, s, c, i, step); err != nil {
				return err
			}
			r.Refreshed += step
			if r.Refreshed%1024 == 0 {
				fmt.Fprintln(os.Stderr, "context-graph confirmed", r.Refreshed)
			}
			i += c.RefreshEvery * step
		}
		return nil
	}); err != nil {
		return nil, err
	}
	r.step("post_ingest_shape")
	db, err := s.pool(true, true, 1)
	if err != nil {
		return nil, err
	}
	defer func() { _ = db.Close() }()
	if err := r.verify(ctx, db); err != nil {
		return nil, err
	}
	checks := checkedIndexes()
	if err := r.prove(ctx, db, "refreshed", checks[:]...); err != nil {
		return nil, err
	}
	r.step("prepare_probes")
	plans, err := plan(ctx, db, c, sh)
	if err != nil {
		return nil, err
	}
	for _, op := range lookups {
		r.step("pre_restart_" + op.name)
		ok, err := op.check(ctx, db, plans[0])
		if err != nil {
			return nil, err
		}
		if !ok {
			r.Misses = true
		}
		r.Before[op.name] = ok
		if op.name == "knn" {
			f, err := corroborate(ctx, db, plans[0])
			if err != nil {
				return nil, err
			}
			r.Vector["before"] = f
			if !f.StoredMatches || !f.CandidateFound {
				r.Misses = true
			}
		}
	}
	return plans, nil
}

func (r *report) runReads(ctx context.Context, s *server, op operation, plans []probe) error {
	// A separate restart per operation prevents the preceding query type
	// from warming this process. OS and Docker caches are left intact.
	r.step("stop_before_" + op.name)
	if _, err := docker(ctx, nil, "stop", "--time=60", s.id); err != nil {
		return err
	}
	r.step("recover_" + op.name)
	start := time.Now()
	info, err := s.start(ctx)
	if err != nil {
		return err
	}
	if info.Version != r.Engine {
		return errors.New("engine changed during run")
	}
	r.Recovery[op.name] = ms(time.Since(start))
	db, err := s.pool(true, true, r.Config.Readers)
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	r.step("cold_" + op.name)
	cold, err := op.measure(ctx, db, plans[:1], 1, false)
	if err != nil {
		return err
	}
	r.Cold[op.name] = cold
	if cold.Recall != 1 {
		r.Misses = true
	}
	r.step("warm_" + op.name)
	warm, err := op.measure(ctx, db, plans, r.Config.Readers, true)
	if err != nil {
		if errors.Is(err, errWarmupMiss) {
			r.Misses = true
		}
		return err
	}
	r.Warm[op.name] = warm
	if warm.Recall != 1 {
		r.Misses = true
	}
	if op.name == "knn" {
		f, err := corroborate(ctx, db, plans[0])
		if err != nil {
			return err
		}
		r.Vector["after"] = f
		if !f.StoredMatches || !f.CandidateFound {
			r.Misses = true
		}
	}
	r.step("usage_" + op.name)
	f, err := s.footprint(ctx)
	if err != nil {
		return err
	}
	r.Usage[op.name] = f
	r.step("recovered_shape_" + op.name)
	if err := r.verify(ctx, db); err != nil {
		return err
	}
	// Check only after both timed reads so the cold probe is still cold.
	switch op.name {
	case "bm25":
		return r.prove(ctx, db, "recovered", checkedIndexes()[0])
	case "knn":
		return r.prove(ctx, db, "recovered", checkedIndexes()[1])
	default:
		return nil
	}
}

func (r *report) maintenance(ctx context.Context, s *server, c config, from, count int) error {
	r.Refresh = &refreshProgress{Step: "connect", From: from, Count: count}
	pool, err := s.pool(true, false, 1)
	if err != nil {
		return err
	}
	err = r.refresh(ctx, pool, c, from, count)
	closed := pool.Close()
	if err != nil {
		return err
	}
	if closed != nil {
		r.Refresh = &refreshProgress{Step: "close", From: from, Count: count}
		return closed
	}
	return nil
}

func (r *report) refresh(ctx context.Context, w *sql.DB, c config, from, count int) error {
	// Keep target resolution inside the measured refresh phase. Use only
	// graph-local public IDs returned by the scoped connection. The SET
	// verifies the stable reference again, and must return that same row.
	start := time.Now()
	targets := make([]int64, count)
	for j := range count {
		r.Refresh = &refreshProgress{Step: "resolve", From: from, Count: count, Offset: j}
		i := from + j*c.RefreshEvery
		if err := w.QueryRowContext(ctx, "MATCH (c:Chunk {ref:$chunkRef}) RETURN id(c)", sql.Named("chunkRef", int64(i))).Scan(&targets[j]); err != nil {
			return err
		}
	}
	r.RefreshCost.ResolveMS += ms(time.Since(start))
	if from == 0 {
		fmt.Fprintln(os.Stderr, "context-graph first targets resolved", time.Now().UTC().Format(time.RFC3339Nano))
	}
	start = time.Now()
	var target interface {
		QueryRowContext(context.Context, string, ...any) *sql.Row
	} = w
	var tx *sql.Tx
	if count > 1 {
		var err error
		r.Refresh = &refreshProgress{Step: "begin", From: from, Count: count}
		tx, err = w.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer func() { _ = tx.Rollback() }()
		target = tx
	}
	for j := range count {
		r.Refresh = &refreshProgress{Step: "update", From: from, Count: count, Offset: j}
		i := from + j*c.RefreshEvery
		var found int64
		err := target.QueryRowContext(ctx, "MATCH (c:Chunk) WHERE c.ref=$chunkRef AND id(c) IN [$nodeKey] SET c.embedding=vectorf32($sampleVector) RETURN id(c)",
			sql.Named("chunkRef", int64(i)), sql.Named("nodeKey", targets[j]), sql.Named("sampleVector", embedding(c.Seed, i, 2))).Scan(&found)
		if err != nil {
			return err
		}
		if found != targets[j] {
			return errors.New("different node after vector update")
		}
	}
	r.RefreshCost.UpdateMS += ms(time.Since(start))
	if tx != nil {
		if from == 0 {
			fmt.Fprintln(os.Stderr, "context-graph first transaction prepared", time.Now().UTC().Format(time.RFC3339Nano))
		}
		start = time.Now()
		r.Refresh.Step = "commit"
		if err := tx.Commit(); err != nil {
			return err
		}
		r.RefreshCost.CommitMS += ms(time.Since(start))
	}
	if from == 0 {
		fmt.Fprintln(os.Stderr, "context-graph first refresh confirmed", time.Now().UTC().Format(time.RFC3339Nano))
	}
	r.Refresh = nil
	return nil
}
