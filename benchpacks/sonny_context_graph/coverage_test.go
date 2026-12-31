package main

import (
	"database/sql"
	"math"
	"testing"
)

func TestIndexCoverageRequiresLiveCompleteBuild(t *testing.T) {
	const size = 120000
	for _, p := range checkedIndexes() {
		evidence := coverage{Indexed: size, Total: size}
		gen := sql.NullInt64{Int64: 9, Valid: p.kind == "vector"}
		if !p.complete(size, "live", p.name, p.kind, 1, gen, evidence) {
			t.Fatal(p.kind)
		}
		for _, state := range []string{"failed", "missing", "building", "changed", "unavailable"} {
			if p.complete(size, state, p.name, p.kind, 1, gen, evidence) {
				t.Fatal(state)
			}
		}
		for _, v := range []float64{0, 0.999, math.NaN(), 1.001} {
			if p.complete(size, "live", p.name, p.kind, v, gen, evidence) {
				t.Fatal(v)
			}
		}
		if p.complete(size, "live", "another", p.kind, 1, gen, evidence) ||
			p.complete(size, "live", p.name, "unknown", 1, gen, evidence) ||
			p.complete(size, "live", p.name, p.kind, 1, gen, coverage{Total: size, Indexed: size - 1}) ||
			p.complete(size, "live", p.name, p.kind, 1, gen, coverage{Total: size + 1, Indexed: size}) {
			t.Fatal("accepted a mismatched build")
		}
		gen.Valid = !gen.Valid
		if p.complete(size, "live", p.name, p.kind, 1, gen, evidence) {
			t.Fatal("unconfirmed generation")
		}
	}
}
