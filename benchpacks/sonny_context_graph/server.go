package main

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"

	"geodedb.com/geode"
)

// Each scenario owns one disposable server. Caller-supplied endpoints and
// credentials are deliberately absent, including for restart measurements.
type server struct {
	id, port, admin, viewer string
}

const (
	graph  = "contextbench"
	tenant = "workshop"
	reader = "observer"
)

var imageName = regexp.MustCompile("^sha256:[0-9a-f]{64}$")

func docker(ctx context.Context, env []string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "docker", args...)
	cmd.Env = append(cmd.Environ(), env...)
	out, err := cmd.Output()
	if err != nil {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		return "", fmt.Errorf("docker %s: %w", args[0], err)
	}
	return strings.TrimSpace(string(out)), nil
}

func create(ctx context.Context, image string) (*server, error) {
	if !imageName.MatchString(image) {
		return nil, errors.New("GEODE_BENCH_IMAGE_ID must be a full local image ID")
	}
	s := &server{admin: "Local writer 8 " + rand.Text(), viewer: "Local viewer 7 " + rand.Text()}
	var key [32]byte
	rand.Read(key[:])
	env := []string{"GEODE_ADMIN_PASSWORD=" + s.admin, fmt.Sprintf("GEODE_AUTH_HMAC_KEY=%x", key)}
	// A daemon can complete a create after the CLI times out. Give this run
	// a unique name and verify ownership before cleanup on that path.
	label := rand.Text()
	name := "sonny-capacity-" + strings.ToLower(label)
	id, err := docker(ctx, env, "create", "--name", name, "--label", "dev.lanning.capacity="+label, "--pull=never", "--no-healthcheck",
		"--cap-drop=ALL", "--security-opt=no-new-privileges", "--pids-limit=1024",
		"--cpus=4", "--memory=12g", "-p", "127.0.0.1::3141/udp",
		"-e", "GEODE_ADMIN_PASSWORD", "-e", "GEODE_AUTH_HMAC_KEY",
		"-e", "GEODE_ALLOW_INSECURE_TLS=1", "-e", "GEODE_STRICT_TENANCY=1",
		image, "serve", "--listen", "0.0.0.0:3141", "--data-dir", "/data", "--log-level", "error")
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
			if e := cleanupCreation(name, label, image); e != nil {
				return nil, errors.Join(err, e)
			}
		}
		return nil, err
	}
	s.id = id
	return s, nil
}

func cleanupCreation(name, label, image string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	for {
		out, err := docker(ctx, nil, "inspect", "--type=container", "--format", `{{.Id}} {{.Image}} {{index .Config.Labels "dev.lanning.capacity"}} {{.State.Status}}`, name)
		if err == nil {
			id, ok := ownedCreation(out, label, image)
			if !ok {
				return errors.New("unrecognized container state during cleanup")
			}
			_, err = docker(ctx, nil, "rm", "--volumes", id)
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
}

func ownedCreation(out, label, image string) (string, bool) {
	f := strings.Fields(out)
	if len(f) != 4 || f[1] != image || f[2] != label || f[3] != "created" || !imageName.MatchString("sha256:"+f[0]) {
		return "", false
	}
	return f[0], true
}

func (s *server) close() error {
	_, err := docker(context.Background(), nil, "rm", "--force", "--volumes", s.id)
	return err
}

func (s *server) connect(scoped, readOnly bool) (*geode.Connector, error) {
	cfg := &geode.Config{Host: "127.0.0.1", Port: s.port, Username: "geode", Password: s.admin,
		Transport: geode.TransportQUIC, InsecureSkipVerify: true, ConnectTimeout: 4}
	if scoped {
		cfg.Tenant = tenant
		cfg.Graph = graph
		cfg.StrictTenancy = true
	}
	if readOnly {
		cfg.Username = reader
		cfg.Password = s.viewer
		cfg.ReadOnly = true
	}
	return geode.NewConnector(cfg)
}
func (s *server) pool(scope, readOnly bool, parallel int) (*sql.DB, error) {
	c, err := s.connect(scope, readOnly)
	if err != nil {
		return nil, err
	}
	db := sql.OpenDB(c)
	db.SetMaxOpenConns(parallel)
	db.SetMaxIdleConns(parallel)
	return db, nil
}

func (s *server) start(ctx context.Context) (*geode.ServerInfo, error) {
	if _, err := docker(ctx, nil, "start", s.id); err != nil {
		return nil, err
	}
	mapping, err := docker(ctx, nil, "port", s.id, "3141/udp")
	if err != nil {
		return nil, err
	}
	host, port, err := net.SplitHostPort(mapping)
	if err != nil || host != "127.0.0.1" || port == "" {
		return nil, errors.New("missing loopback port")
	}
	s.port = port
	c, err := s.connect(false, false)
	if err != nil {
		return nil, err
	}
	defer func() { _ = c.Close() }()
	deadline, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	for {
		if info, err := c.ServerInfo(deadline); err == nil {
			return info, nil
		}
		state, err := docker(deadline, nil, "inspect", "-f", "{{.State.Running}}", s.id)
		if err != nil || state != "true" {
			return nil, errors.New("server exited before readiness")
		}
		select {
		case <-deadline.Done():
			return nil, deadline.Err()
		case <-time.After(500 * time.Millisecond):
		}
	}
}

func (s *server) configure(ctx context.Context) error {
	db, err := s.pool(false, false, 1)
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	var ok bool
	if err := db.QueryRowContext(ctx, "CALL geode.tenant.create('workshop') YIELD created").Scan(&ok); err != nil || !ok {
		return errors.New("register benchmark organization")
	}
	// The only generated literal in account setup is a one-use random
	// local passphrase. Do not expose database diagnostics or statements.
	for _, q := range []string{
		"CREATE USER observer SET PASSWORD '" + s.viewer + "'",
		"ALTER USER observer SET ROLE readonly",
		"GRANT READ ON GRAPH contextbench TO observer",
	} {
		if _, err := db.ExecContext(ctx, q); err != nil {
			return errors.New("register reader")
		}
	}
	if err := db.QueryRowContext(ctx, "CALL geode.tenant.grant('observer','workshop') YIELD granted").Scan(&ok); err != nil || !ok {
		return errors.New("assign reader to benchmark organization")
	}
	return nil
}

type footprint struct {
	RSS     int64 `json:"rss_bytes"`
	Written int64 `json:"writable_layer_bytes"`
}

func (s *server) footprint(ctx context.Context) (footprint, error) {
	out, err := docker(ctx, nil, "top", s.id, "-eo", "pid,rss")
	if err != nil {
		return footprint{}, err
	}
	var rss int64
	for _, line := range strings.Split(out, "\n") {
		pair := strings.Fields(line)
		if len(pair) != 2 {
			return footprint{}, errors.New("unexpected docker top row")
		}
		if pair[0] == "PID" && pair[1] == "RSS" {
			continue
		}
		item := pair[1]
		n, err := strconv.ParseInt(item, 10, 64)
		if err != nil {
			return footprint{}, errors.New("unexpected docker top rss")
		}
		rss += n * 1024
	}
	size, err := docker(ctx, nil, "inspect", "--size", "-f", "{{.SizeRw}}", s.id)
	if err != nil {
		return footprint{}, err
	}
	bytes, err := strconv.ParseInt(size, 10, 64)
	if err != nil || bytes <= 0 || rss <= 0 {
		return footprint{}, errors.New("process or disk measurement unavailable")
	}
	return footprint{RSS: rss, Written: bytes}, nil
}
