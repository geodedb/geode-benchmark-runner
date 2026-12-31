package main

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"time"
)

// A successful DDL response alone does not certify that the engine built
// an index. Require one specific live index over every visible chunk.
// Only fixture constants and counts enter the report.
var errIndexCoverage = errors.New("live index coverage could not be confirmed")

type coverage struct {
	Indexed      int64   `json:"indexed"`
	Total        int64   `json:"total"`
	Generation   int64   `json:"generation,omitempty"`
	Milliseconds float64 `json:"elapsed_ms"`
	Complete     bool    `json:"complete"`
}
type indexProbe struct {
	name, kind, query string
}

func checkedIndexes() [2]indexProbe {
	return [2]indexProbe{
		{"bodies", "fulltext", "CALL geode.retrieval.coverage('Chunk','body')"},
		{"vectors", "vector", "CALL geode.retrieval.coverage('Chunk','embedding')"},
	}
}

func (p indexProbe) complete(n int, state, name, kind string, ratio float64, gen sql.NullInt64, c coverage) bool {
	if state != "live" || name != p.name || kind != p.kind || n <= 0 || c.Indexed != int64(n) || c.Total != int64(n) || ratio != 1 {
		return false
	}
	return (p.kind == "fulltext" && !gen.Valid) || (p.kind == "vector" && gen.Valid && gen.Int64 > 0)
}

func (p indexProbe) read(ctx context.Context, db *sql.DB, n int) (coverage, error) {
	rows, err := db.QueryContext(ctx, p.query)
	if err != nil {
		return coverage{}, err
	}
	defer rows.Close()
	columns, err := rows.Columns()
	if err != nil || !slices.Equal(columns, []string{"indexed", "total", "coverage", "index_name", "index_kind", "generation", "state"}) || !rows.Next() {
		return coverage{}, errIndexCoverage
	}
	var c coverage
	var name, kind, state sql.NullString
	var generation sql.NullInt64
	var ratio float64
	if err = rows.Scan(&c.Indexed, &c.Total, &ratio, &name, &kind, &generation, &state); err != nil || rows.Next() || rows.Err() != nil || ctx.Err() != nil {
		return coverage{}, errIndexCoverage
	}
	c.Complete = p.complete(n, state.String, name.String, kind.String, ratio, generation, c)
	if c.Complete && generation.Valid {
		c.Generation = generation.Int64
	}
	if !c.Complete {
		return c, errIndexCoverage
	}
	return c, nil
}

func (r *report) prove(ctx context.Context, db *sql.DB, stage string, probes ...indexProbe) error {
	for _, p := range probes {
		phase := stage + "_" + p.kind
		r.step(phase)
		start := time.Now()
		check, err := p.read(ctx, db, r.Shape.Chunks)
		check.Milliseconds = ms(time.Since(start))
		r.Coverage[phase] = check
		if err != nil {
			return err
		}
	}
	return nil
}

func (r *report) proveBuild(ctx context.Context, s *server) error {
	r.step("check_build")
	db, err := s.pool(true, true, 1)
	if err != nil {
		return err
	}
	probes := checkedIndexes()
	return errors.Join(r.prove(ctx, db, "built", probes[:]...), db.Close())
}
