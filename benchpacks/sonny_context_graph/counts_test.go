package main

import (
	"database/sql"
	"errors"
	"strings"
	"testing"
)

func TestGraphCountsTrackEachPhase(t *testing.T) {
	sh, _ := topology("reference")
	for _, tc := range []struct {
		name          string
		delta         int
		readErr, want error
	}{
		{"matches", 0, nil, nil},
		{"over", 1, nil, errShapeCount},
		{"under", -1, nil, errShapeCount},
		{"missing", 0, sql.ErrNoRows, errMissingCount},
		{"failed-read", 0, errors.New("internal query"), nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := report{Shape: sh, Stage: "post_ingest_shape"}
			totals := map[string]int{"(n:Repo)": 8, "(n:File)": 4000, "(n:Symbol)": 40000, "(n:Doc)": 12000, "(n:Chunk)": 120000,
				"()-[n:CONTAINS]->()": 164000, "()-[n:CALLS]->()": 120000, "()-[n:DEPENDS_ON]->()": 120000,
				"()-[n:MENTIONS]->()": 240000, "()-[n:SUPERSEDES]->()": 8000}
			read := func(pattern string) (int, error) {
				count, ok := totals[pattern]
				if !ok {
					t.Fatal("unrecognized count query")
				}
				if pattern == "()-[n:CALLS]->()" {
					return count + tc.delta, tc.readErr
				}
				return count, nil
			}
			err := r.checkShape(read)
			if err == nil {
				if tc.want != nil || tc.readErr != nil || len(r.Counts) != 10 {
					t.Fatal("expected complete count evidence")
				}
				r.Stage = "recovered_shape_knn"
				if r.checkShape(read) != nil || len(r.Counts) != 20 {
					t.Fatal("lost pre-restart evidence")
				}
				return
			}
			if tc.want == nil && tc.readErr == nil || tc.want != nil && !errors.Is(err, tc.want) || len(r.Counts) != 7 || r.Stage != "post_ingest_shape_calls" {
				t.Fatalf("unexpected stop %s", r.Stage)
			}
			if strings.Contains(status(err), "internal query") {
				t.Fatal("diagnostics exposed worker error")
			}
			last := r.Counts[r.Stage]
			if last.Expected != 120000 || (last.Actual == nil) != (tc.readErr != nil) || last.Actual != nil && *last.Actual != last.Expected+tc.delta {
				t.Fatal("lost count diagnostic")
			}
		})
	}
}
