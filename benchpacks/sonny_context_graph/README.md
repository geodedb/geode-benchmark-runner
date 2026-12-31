# Sonny context graph capacity check

This scenario measures how long a newly started Geode process takes to
answer a question and how often it finds the expected document. It also
checks the stored embedding and the top twenty candidates independently,
so a missing search result can be investigated without treating the
larger result set as a successful first choice.

## Run on a test worker

Use Linux with a local Docker daemon, at least four CPUs, headroom for
a 12 GiB container and Go 1.27.5 with access to the pinned Geode Go
module. The real server must support strict tenancy, index discovery,
bound text queries and weighted paths. Use the reviewed build's local
image ID. This scenario never pulls a server or takes an endpoint.

```sh
make test-sonny-context
export GEODE_BENCH_IMAGE_ID="$(docker image inspect --format '{{.Id}}' "$REVIEWED_GEODE")"
make --silent sonny-context > smoke.json
cd benchpacks/sonny_context_graph
GOWORK=off go run -mod=readonly . -size small -samples 40 -readers 4 \
  -refresh-every 30 -batch 64 > small.json
```

Review the image and record the source revision that produced it before
running the command. Use the same hardware, image, inputs, flags and Go
toolchain for comparisons. The benchmark creates one disposable
instance, a synthetic organization and a separate read-only observer.
It binds a random UDP port on loopback, accepts the disposable server's
self-signed TLS certificate and deletes the container on exit. Run
only on an isolated worker. A four-hour deadline bounds the workload.
Interrupt it with Ctrl+C to request cleanup. After an interrupted
daemon operation, check for a leftover container with the
`dev.lanning.capacity` label, verify its identity and remove only the
one created by that run.

## Corpus and scale

| Size | Repositories | Files | Symbols | Documents | Chunks | Relationships |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| smoke | 2 | 4 | 40 | 12 | 120 | 652 |
| small | 4 | 40 | 400 | 120 | 1,200 | 6,520 |
| medium | 8 | 400 | 4,000 | 1,200 | 12,000 | 65,200 |
| reference | 8 | 4,000 | 40,000 | 12,000 | 120,000 | 652,000 |

The reference topology in SONNY-668 has 176,008 nodes. Repository
and document containment, directed calls and dependencies, symbol
mentions and document replacements are checked separately after
ingestion and every restart. Each chunk carries a reproducible
1,024-dimensional cosine embedding, unique term and generation number.
Each file is one parameterized write. The final statement connects files
to repositories. The runner records a SHA-256 of the initial inputs and
a separate SHA-256 of the embedded Go sources and module files. The seed
defaults to 20260906. Record the refresh stride and batch size alongside
these digests. They determine subsequent writes.

`-refresh-every N` replaces every Nth vector starting at zero.
`-batch 1` commits each change separately. Larger values group updates
in transactions of at most 256 changes. Use `-size reference` only on a
dedicated capacity worker. A smaller run does not establish throughput
or recovery time at reference scale.

## Read a result

The JSON report includes the image, server and client versions, machine,
limits, configuration, timestamps and the last completed write counts.
Progress goes to standard error. Check the exit status and `result` before
using results. A failed operation can leave some fields empty. Preserve
the report for investigation. If the worker exited before cleanup and
Docker still knows its outcome, `worker_exit` gives its code and the
out-of-memory flag. Exit code 137 alone cannot establish the cause.

- `build` gives elapsed time and items per second for ingest, text
  indexing, vector indexing and re-embedding. Ingest counts nodes and
  relationships. The other three count chunks.
- Each operation starts with a fresh process on the same data. The
  start-to-discovery time excludes the first read. The cold sample
  includes connection setup and lazy index rebuild. Host page cache
  and Docker cache remain intact.
- Warm samples use one reserved connection per reader. Each reader
  makes one untimed priming request before the shared starting signal.
  An incorrect priming result fails the run before timing starts.
  The report gives measured request count, throughput, nearest-rank
  p50, p95 and p99 in milliseconds, and the fraction of correct first
  results. Use enough samples for the percentiles being compared.
- Check exact lookup, BM25, cosine nearest neighbor and a bounded
  three-edge weighted path independently. A correct answer must have
  the expected identity. The path also needs the expected cost and
  order. Any scored miss, incorrect stored vector, missing reference
  candidate, shape mismatch or protocol error fails the check.
- `post_query_resources` records resident bytes and the Docker
  writable layer after each workload. These snapshots exclude peak
  memory, external volumes and the base image.
- Federation discovery covers authorization, deterministic top results
  and partial failures. A single process cannot establish distributed
  service guarantees. Federation stays unqualified even when the server
  advertises all three capabilities.

Keep credentials, customer data and raw database statements out of
published evidence. This fixture uses only generated data.

## Small run on December 30, 2026

The [synthetic run](evidence/small-71bf1a145.json) covers Geode
71bf1a145b67ef92b008e54f9f72db53498fc2de and the released v0.2.5
client. The worker reported 7,943,444 kB of memory, below the container
ceiling. Use this run to check reproducibility and first results only.

All four cold reads and 160 measured warm reads returned the expected
first result. The first vector lookup took 26.17 seconds after restart.
The forty subsequent queries had a median of 171 ms and a p95 of
276 ms. A previous exploratory run on another worker missed its first
vector result after restart. The runner now checks the stored vector and
its position among the first twenty candidates across restart. Keep the
first-result check on every run.

## Medium and reference runs on December 31, 2026

Both runs used Geode `22d1142d0`, Go client `v0.2.6`, four readers and
40 timed requests per operation. Each report contains the complete image
ID, hardware, limits, input and runner digests, build costs, disk use and
resident memory. To reproduce them, set `GEODE_BENCH_IMAGE_ID` to the
reviewed local image as above. From `benchpacks/sonny_context_graph` run

```sh
GOWORK=off go run -mod=readonly . -size medium -readers 4 -samples 40 \
  -refresh-every 60 -batch 256 > medium.json
GOWORK=off go run -mod=readonly . -size reference -readers 4 -samples 40 \
  -refresh-every 600 -batch 256 > reference.json
```

| Scenario | First vector read after restart | Warm vector p95 | Time to refresh 200 vectors |
| --- | ---: | ---: | ---: |
| [Medium](evidence/medium-22d1142d0.json) | 79.2 s | 49.3 ms | 102.1 s |
| [Reference](evidence/reference-22d1142d0.json) | 1,562.3 s | 108.9 ms | 1,923.3 s |

Every cold and timed warm query in both runs returned the expected
first result. At reference scale, the transaction that refreshed the
vectors spent 0.7 seconds resolving identifiers, 1.4 seconds updating
values and 1,921.2 seconds committing. A first vector search after restart
took over 26 minutes. Allow for these delays when planning recovery.

These scenarios measure one container. Repeated recovery under load and
multi-shard routing still need separate measurements.

[Review the runner and recorded inputs](https://gitlab.devnw.com/geode/geode-benchmark-runner/-/merge_requests/1).
For repeated measurements, keep the first run as well as each retry.
Record the number of runs that returned a wrong first answer and the
number that failed before completing a query alongside timing summaries.
A successful retry leaves the first result in that count.
