package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"reflect"
	"slices"
	"sync"
	"time"

	"geodedb.com/geode"
)

type timing struct {
	Queries   int     `json:"queries"`
	Readers   int     `json:"readers"`
	Recall    float64 `json:"recall_at_1"`
	PerSecond float64 `json:"queries_per_second"`
	P50       float64 `json:"p50_ms"`
	P95       float64 `json:"p95_ms"`
	P99       float64 `json:"p99_ms"`
}

func ms(d time.Duration) float64 { return float64(d) / float64(time.Millisecond) }

func summarize(readers, hits int, latencies []time.Duration, elapsed time.Duration) timing {
	slices.Sort(latencies)
	n := len(latencies)
	p := func(percentile int) float64 { return ms(latencies[(n*percentile+99)/100-1]) }
	return timing{n, readers, float64(hits) / float64(n), float64(n) / elapsed.Seconds(), p(50), p(95), p(99)}
}

// Every answer points to one expected row. Key, body and query vector are
// generated independently of the engine. Only the server-assigned node ID
// needs to be looked up ahead of time for the term and path checks.
type probe struct {
	chunk, wordID int64
	vector        geode.Vector
	path          []any
}

func plan(ctx context.Context, r *sql.DB, c config, sh shape) ([]probe, error) {
	plans := make([]probe, c.Rounds)
	for i := range plans {
		file := i % sh.Files
		ref := file*chunksPerFile + (i*7)%chunksPerFile
		version := 1
		if ref%c.RefreshEvery == 0 {
			version = 2
		}
		p := probe{chunk: int64(ref), vector: embedding(c.Seed, ref, version)}
		if err := r.QueryRowContext(ctx, "MATCH (c:Chunk {ref:$chunkRef}) RETURN id(c)", sql.Named("chunkRef", p.chunk)).Scan(&p.wordID); err != nil {
			return nil, err
		}
		// The only route of at most three CALLS hops from offset zero to
		// offset nine takes steps 3, 3 and 3. Each costs 0.375, rounded to
		// two decimal places only at the end by the server.
		for _, offset := range []int{0, 3, 6, 9} {
			var id int64
			if err := r.QueryRowContext(ctx, "MATCH (s:Symbol {ref:$symbolKey}) RETURN id(s)", sql.Named("symbolKey", int64(file*symbolsPerFile+offset))).Scan(&id); err != nil {
				return nil, err
			}
			p.path = append(p.path, id)
		}
		plans[i] = p
	}
	return plans, nil
}

type queryer interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}
type operation struct {
	name   string
	query  string
	bind   func(probe) []any
	verify func(probe, *sql.Rows) (bool, error)
}

func idHit(p probe, rows *sql.Rows) (bool, error) {
	var id int64
	err := rows.Scan(&id)
	return id == p.wordID, err
}

var lookups = []operation{
	{"exact", "MATCH (c:Chunk {ref:$chunkRef}) RETURN id(c)",
		func(p probe) []any { return []any{sql.Named("chunkRef", p.chunk)} }, idHit},
	{"bm25", "CALL geode.fts.search('bodies',$words,1)",
		func(p probe) []any { return []any{sql.Named("words", marker(int(p.chunk)))} },
		func(p probe, r *sql.Rows) (bool, error) {
			var id int64
			var score float64
			err := r.Scan(&id, &score)
			return id == p.wordID && score > 0 && !math.IsInf(score, 0), err
		}},
	{"knn", "MATCH (c:Chunk) WHERE id(c) IN knn('embedding',vectorf32($needle),1,'cosine') RETURN id(c)",
		func(p probe) []any { return []any{sql.Named("needle", p.vector)} }, idHit},
	{"traversal", `CALL algo.dijkstra.stream($sourceKey,$destinationKey,{
 direction:'outgoing',relationshipTypes:['CALLS'],relationshipWeightProperty:'w',
 maxDepth:3,maxNodes:80,maxNeighbors:4,maxTimeMs:5000,maxCost:2})`,
		func(p probe) []any {
			return []any{sql.Named("sourceKey", p.path[0]), sql.Named("destinationKey", p.path[3])}
		},
		func(p probe, r *sql.Rows) (bool, error) {
			var nodes any
			var cost float64
			err := r.Scan(&nodes, &cost)
			return reflect.DeepEqual(nodes, p.path) && math.Abs(cost-1.125) < 0.006, err
		}},
}

func (op operation) check(ctx context.Context, db queryer, p probe) (bool, error) {
	rows, err := db.QueryContext(ctx, op.query, op.bind(p)...)
	if err != nil {
		return false, err
	}
	defer func() { _ = rows.Close() }()
	if !rows.Next() {
		return false, rows.Err()
	}
	ok, err := op.verify(p, rows)
	if err != nil {
		return false, err
	}
	if rows.Next() {
		return false, errors.New("expected one result")
	}
	return ok, rows.Err()
}

var errWarmupMiss = errors.New("warm-up query missed its reference answer")

func warmupResult(hit bool, err error) error {
	if err == nil && !hit {
		return errWarmupMiss
	}
	return err
}

func (op operation) measure(ctx context.Context, r *sql.DB, plans []probe, readers int, warm bool) (timing, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	times := make([]time.Duration, len(plans))
	matched := make([]bool, len(plans))
	// Reserve one connection per reader before timing warm queries. Without
	// this barrier, slow TLS handshakes enter the warm tail and short samples
	// can all be served by the first connection in the pool.
	clients := make([]queryer, readers)
	for i := range clients {
		clients[i] = r
		if warm {
			conn, err := r.Conn(ctx)
			if err != nil {
				return timing{}, err
			}
			defer func() { _ = conn.Close() }()
			// Check one fixed reference to warm each connection. Every
			// measured query still compares its own expected answer.
			if err := warmupResult(op.check(ctx, conn, plans[0])); err != nil {
				return timing{}, err
			}
			clients[i] = conn
		}
	}
	start := make(chan struct{})
	var wg sync.WaitGroup
	var first error
	var once sync.Once
	for worker := range readers {
		wg.Go(func() {
			<-start
			for i := worker; i < len(plans); i += readers {
				ts := time.Now()
				ok, err := op.check(ctx, clients[worker], plans[i])
				if err != nil {
					once.Do(func() { first = err; cancel() })
					return
				}
				times[i] = time.Since(ts)
				matched[i] = ok
			}
		})
	}
	ts := time.Now()
	close(start)
	wg.Wait()
	elapsed := time.Since(ts)
	if first != nil {
		return timing{}, fmt.Errorf("%s: %w", op.name, first)
	}
	hits := 0
	for _, hit := range matched {
		if hit {
			hits++
		}
	}
	return summarize(readers, hits, times, elapsed), nil
}

// Check storage and a larger candidate set separately. Neither can replace
// the original nearest-neighbor answer in recall or latency measurements.
type fidelity struct {
	StoredMatches  bool `json:"stored_vector_matches"`
	CandidateFound bool `json:"in_first_20_candidates"`
}

func corroborate(ctx context.Context, db *sql.DB, p probe) (fidelity, error) {
	var f fidelity
	var cosine float64
	err := db.QueryRowContext(ctx, "MATCH (c:Chunk {ref:$chunkRef}) RETURN vector_cosine(c.embedding,vectorf32($needle))",
		sql.Named("chunkRef", p.chunk), sql.Named("needle", p.vector)).Scan(&cosine)
	if err != nil {
		return f, err
	}
	f.StoredMatches = math.Abs(cosine-1) < 1e-5
	rows, err := db.QueryContext(ctx, "MATCH (c:Chunk) WHERE id(c) IN knn('embedding',vectorf32($needle),20,'cosine') RETURN id(c)", sql.Named("needle", p.vector))
	if err != nil {
		return f, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return f, err
		}
		if id == p.wordID {
			f.CandidateFound = true
		}
	}
	return f, rows.Err()
}
