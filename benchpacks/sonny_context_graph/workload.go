package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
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

func (sh shape) verify(ctx context.Context, r *sql.DB) error {
	for _, check := range []struct {
		pattern string
		expect  int
	}{
		{"(n:Repo)", sh.Repos}, {"(n:File)", sh.Files}, {"(n:Symbol)", sh.Symbols},
		{"(n:Doc)", sh.Docs}, {"(n:Chunk)", sh.Chunks},
		{"()-[n:CONTAINS]->()", sh.Contains}, {"()-[n:CALLS]->()", sh.Calls},
		{"()-[n:DEPENDS_ON]->()", sh.DependsOn}, {"()-[n:MENTIONS]->()", sh.Mentions},
		{"()-[n:SUPERSEDES]->()", sh.Supersedes},
	} {
		var count int
		if err := r.QueryRowContext(ctx, "MATCH "+check.pattern+" RETURN count(n)").Scan(&count); err != nil {
			return err
		}
		if count != check.expect {
			return fmt.Errorf("shape %s expected %d, received %d", check.pattern, check.expect, count)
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
		{"text_index", "CREATE INDEX bodies FOR (n:Chunk) ON (n.body) USING fulltext"},
		{"vector_index", "CREATE INDEX vectors ON Chunk (embedding) USING vector WITH (metric = 'cosine')"},
	} {
		if err := r.measure(idx.name, sh.Chunks, func() error { _, e := w.ExecContext(ctx, idx.ddl); return e }); err != nil {
			return nil, err
		}
	}
	if err := r.measure("reembed", (sh.Chunks-1)/c.RefreshEvery+1, func() error {
		for i := 0; i < sh.Chunks; {
			step := min(c.Batch, 1+(sh.Chunks-i-1)/c.RefreshEvery)
			if err := refresh(ctx, w, c, i, step); err != nil {
				return err
			}
			r.Refreshed += step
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
	if err := sh.verify(ctx, db); err != nil {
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
	return r.Shape.verify(ctx, db)
}

func refresh(ctx context.Context, w *sql.DB, c config, from, count int) error {
	var target interface {
		ExecContext(context.Context, string, ...any) (sql.Result, error)
	} = w
	var tx *sql.Tx
	if count > 1 {
		var err error
		tx, err = w.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer func() { _ = tx.Rollback() }()
		target = tx
	}
	for j := range count {
		i := from + j*c.RefreshEvery
		_, err := target.ExecContext(ctx, "MATCH (c:Chunk {ref:$chunkRef}) SET c.embedding=vectorf32($sampleVector)",
			sql.Named("chunkRef", int64(i)), sql.Named("sampleVector", embedding(c.Seed, i, 2)))
		if err != nil {
			return err
		}
	}
	if tx != nil {
		return tx.Commit()
	}
	return nil
}
