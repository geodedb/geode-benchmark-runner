package main

import (
	"context"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"syscall"
	"time"

	"geodedb.com/geode"
)

//go:embed *.go go.mod go.sum
var source embed.FS

type config struct {
	Size         string `json:"size"`
	Seed         uint64 `json:"seed"`
	Rounds       int    `json:"samples_per_operation"`
	Readers      int    `json:"concurrent_readers"`
	Batch        int    `json:"updates_per_commit"`
	RefreshEvery int    `json:"reembed_stride"`
}
type host struct {
	OS, Arch, CPU, RAM, Go string
	CPUs                   int
}

func (r *report) step(name string) {
	r.Stage = name
	fmt.Fprintln(os.Stderr, "context-graph", name, time.Now().UTC().Format(time.RFC3339Nano))
}

type refreshProgress struct {
	Step   string `json:"step"`
	From   int    `json:"from"`
	Count  int    `json:"count"`
	Offset int    `json:"offset"`
}
type refreshBreakdown struct {
	ResolveMS float64 `json:"resolve_ms"`
	UpdateMS  float64 `json:"update_ms"`
	CommitMS  float64 `json:"commit_ms"`
}
type workerExit struct {
	Code            int  `json:"code"`
	KilledForMemory bool `json:"out_of_memory"`
}

var errWorkerMemory = errors.New("test worker reached its memory limit")

// Do not copy server logs or a full Docker inspection into the report.
// Only Docker's explicit OOM verdict can explain an out-of-memory exit.
func (r *report) withExit(prev error, state string) error {
	fields := strings.Fields(state)
	if len(fields) != 3 || fields[0] != "false" || fields[1] != "true" && fields[1] != "false" {
		return prev
	}
	code, err := strconv.ParseUint(fields[2], 10, 8)
	if err != nil {
		return prev
	}
	r.Exit = &workerExit{Code: int(code), KilledForMemory: fields[1] == "true"}
	if r.Exit.KilledForMemory {
		return errors.Join(prev, errWorkerMemory)
	}
	return prev
}

type report struct {
	Exit          *workerExit           `json:"worker_exit,omitempty"`
	Counts        map[string]countCheck `json:"count_checks"`
	Coverage      map[string]coverage   `json:"index_checks"`
	RefreshCost   refreshBreakdown      `json:"refresh_cost"`
	Refresh       *refreshProgress      `json:"interrupted_batch,omitempty"`
	Failure       string                `json:"failure,omitempty"`
	Schema        string                `json:"schema"`
	FilesIngested int                   `json:"files_ingested"`
	Refreshed     int                   `json:"vectors_refreshed"`
	Finished      time.Time             `json:"finished_utc"`
	Started       time.Time             `json:"started_utc"`
	Input         string                `json:"input_sha256"`
	Source        string                `json:"runner_sha256"`
	Image         string                `json:"image_id"`
	Engine        string                `json:"engine_version"`
	Hardware      host                  `json:"host"`
	Limits        string                `json:"container_limits"`
	Client        string                `json:"client"`
	Config        config                `json:"config"`
	Shape         shape                 `json:"shape"`
	Dimensions    int                   `json:"dimensions"`
	Build         map[string]phase      `json:"build"`
	Cold          map[string]timing     `json:"cold"`
	Warm          map[string]timing     `json:"warm"`
	Recovery      map[string]float64    `json:"start_to_discovery_ms"`
	Usage         map[string]footprint  `json:"post_query_resources"`
	Federation    string                `json:"federation"`
	Vector        map[string]fidelity   `json:"reference_vector"`
	Before        map[string]bool       `json:"pre_restart_hits"`
	Misses        bool                  `json:"recall_loss"`
	Stage         string                `json:"stage"`
	Result        string                `json:"result"`
}

func clientVersion() string {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return "unavailable"
	}
	for _, dep := range info.Deps {
		if dep.Path == "geodedb.com/geode" {
			if dep.Replace != nil {
				return "local replacement (unqualified)"
			}
			return dep.Path + " " + dep.Version + " over QUIC"
		}
	}
	return "unavailable"
}

func sourceHash() (string, error) {
	files, err := source.ReadDir(".")
	if err != nil {
		return "", err
	}
	h := sha256.New()
	for _, entry := range files {
		data, err := source.ReadFile(entry.Name())
		if err != nil {
			return "", err
		}
		if _, err := fmt.Fprintf(h, "%s/%d/", entry.Name(), len(data)); err != nil {
			return "", err
		}
		if _, err := h.Write(data); err != nil {
			return "", err
		}
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func readProperty(path, key string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(data), "\n") {
		name, value, ok := strings.Cut(line, ":")
		if ok && strings.TrimSpace(name) == key {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

func (c config) validate() (shape, error) {
	sh, err := topology(c.Size)
	if err != nil {
		return shape{}, err
	}
	if c.Batch < 1 || c.Batch > 256 || c.Readers < 1 || c.Readers > 32 || c.Rounds < c.Readers || c.Rounds > 4096 || c.RefreshEvery < 1 || c.RefreshEvery > sh.Chunks {
		return shape{}, errors.New("use 1 to 256 updates per commit, 1 to 32 readers, at least one sample per reader, at most 4096 samples and a positive stride within the dataset")
	}
	return sh, nil
}

func (r *report) run(ctx context.Context) (failure error) {
	r.step("configuration")
	sh, err := r.Config.validate()
	if err != nil {
		return err
	}
	r.Schema = "sonny-context-graph/v1"
	r.Shape = sh
	r.Limits = "4 CPUs, 12 GiB RAM, 1024 processes"
	r.Client = clientVersion()
	r.Started = time.Now().UTC()
	r.Dimensions = dimensions
	r.Hardware = host{OS: runtime.GOOS, Arch: runtime.GOARCH, Go: runtime.Version(), CPUs: runtime.NumCPU(),
		CPU: readProperty("/proc/cpuinfo", "model name"), RAM: readProperty("/proc/meminfo", "MemTotal")}
	r.Source, err = sourceHash()
	if err != nil {
		return err
	}
	r.Input, err = corpusHash(sh, r.Config.Seed)
	if err != nil {
		return err
	}
	r.Coverage = make(map[string]coverage)
	r.Build = make(map[string]phase)
	r.Vector = make(map[string]fidelity)
	r.Before = make(map[string]bool)
	r.Cold = make(map[string]timing)
	r.Warm = make(map[string]timing)
	r.Recovery = make(map[string]float64)
	r.Usage = make(map[string]footprint)
	r.step("create")
	s, err := create(ctx, r.Image)
	if err != nil {
		return err
	}
	defer func() {
		if failure != nil {
			// Capture the worker outcome before cleanup, even on parent timeout.
			inspect, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			state, err := docker(inspect, nil, "inspect", "-f", "{{.State.Running}} {{.State.OOMKilled}} {{.State.ExitCode}}", s.id)
			cancel()
			if err == nil {
				failure = r.withExit(failure, state)
			}
		}
		if err := s.close(); err != nil {
			if failure == nil {
				r.step("cleanup")
			} else {
				r.Stage += "_and_cleanup"
			}
			failure = errors.Join(failure, err)
		}
	}()
	r.step("discover")
	info, err := s.start(ctx)
	if err != nil {
		return err
	}
	r.Engine = info.Version
	for _, name := range []string{"retrieval_ready", "fts_search", "weighted_path_raw_property"} {
		if !info.Capabilities.Has(name) {
			return fmt.Errorf("required engine capability unavailable: %s", name)
		}
	}
	r.Federation = "not qualified"
	for _, name := range []string{"federation_authorization_preserved", "federation_deterministic_topk", "federation_partial_shard_errors"} {
		if !info.Capabilities.Has(name) {
			r.Federation = "unavailable"
			break
		}
	}
	r.step("provision")
	if err := s.configure(ctx); err != nil {
		return err
	}
	probes, err := r.load(ctx, s)
	if err != nil {
		return err
	}
	for _, op := range lookups {
		if err := r.runReads(ctx, s, op, probes); err != nil {
			return err
		}
	}
	if r.Misses {
		r.step("recall")
		return errors.New("a query missed its reference answer")
	}
	r.step("complete")
	return nil
}

func status(err error) string {
	if errors.Is(err, errWorkerMemory) {
		return errWorkerMemory.Error()
	}
	if errors.Is(err, errWarmupMiss) {
		return errWarmupMiss.Error()
	}
	if errors.Is(err, errShapeCount) {
		return errShapeCount.Error()
	}
	if errors.Is(err, errMissingCount) {
		return errMissingCount.Error()
	}
	if errors.Is(err, errIndexCoverage) {
		return errIndexCoverage.Error()
	}
	var g *geode.DriverError
	if errors.As(err, &g) {
		if g.Code == "57014" {
			for _, kind := range []string{"ReadQueryCancelled", "WriteQueryCancelled", "VectorBuildCancelled"} {
				if strings.HasPrefix(g.Message, kind+":") {
					return "database status 57014 (" + kind + ")"
				}
			}
		}
		if len(g.Code) == 5 && strings.IndexFunc(g.Code, func(c rune) bool { return !(c >= '0' && c <= '9' || c >= 'A' && c <= 'Z') }) < 0 {
			return "database status " + g.Code
		}
		return "database error"
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "deadline exceeded"
	}
	if errors.Is(err, context.Canceled) {
		return "interrupted"
	}
	return "check the local test worker and required configuration"
}

func execute(ctx context.Context, c config, w io.Writer) error {
	image := os.Getenv("GEODE_BENCH_IMAGE_ID")
	if !imageName.MatchString(image) {
		return errors.New("set GEODE_BENCH_IMAGE_ID to a reviewed full local image ID")
	}
	r := report{Config: c, Image: image, Result: "failed"}
	err := r.run(ctx)
	r.Finished = time.Now().UTC()
	if err == nil {
		r.Result = "passed"
	} else {
		r.Failure = status(err)
	}
	encoder := json.NewEncoder(w)
	encoder.SetIndent("", "  ")
	if e := encoder.Encode(r); e != nil {
		return e
	}
	if err != nil {
		return fmt.Errorf("%s failed: %s", r.Stage, status(err))
	}
	return nil
}

func main() {
	var c config
	flag.StringVar(&c.Size, "size", "smoke", "smoke, small, medium or reference")
	flag.Uint64Var(&c.Seed, "seed", defaultSeed, "corpus seed")
	flag.IntVar(&c.Readers, "readers", 2, "concurrent readers")
	flag.IntVar(&c.Rounds, "samples", 12, "warm samples per operation")
	flag.IntVar(&c.Batch, "batch", 32, "maximum updates per commit, 1 uses autocommit")
	flag.IntVar(&c.RefreshEvery, "refresh-every", 10, "replace every Nth embedding")
	flag.Parse()
	if _, err := c.validate(); err != nil || flag.NArg() != 0 {
		flag.Usage()
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	ctx, cancel := context.WithTimeout(ctx, 4*time.Hour)
	err := execute(ctx, c, os.Stdout)
	cancel()
	stop()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
