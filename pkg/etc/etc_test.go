package etc

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/container-registry/dependencytrack-harbor-adapter/pkg/dtrack"
)

func TestGetConfigDefaults(t *testing.T) {
	cfg, err := GetConfig()
	require.NoError(t, err)
	assert.Equal(t, ":8080", cfg.API.Addr)
	assert.Equal(t, "/usr/local/bin/syft", cfg.Syft.Binary)
	assert.Equal(t, "/home/scanner/work", cfg.Syft.WorkDir)
	assert.Equal(t, 5*time.Minute, cfg.Syft.Timeout)
	assert.Equal(t, 60*time.Second, cfg.DTrack.Timeout)
	assert.Equal(t, "harbor.scanner.dependencytrack:data-store", cfg.RedisStore.Namespace)
	assert.Equal(t, "harbor.scanner.dependencytrack:job-queue", cfg.JobQueue.Namespace)
	assert.Equal(t, "redis", cfg.Store.Backend)
}

func TestLockTTLDerivedFromTimeout(t *testing.T) {
	t.Setenv("SCANNER_SYFT_TIMEOUT", "2m")
	cfg, err := GetConfig()
	require.NoError(t, err)
	// Not a copied 5m constant: TTL tracks the configured scan timeout + backstop.
	assert.Equal(t, 2*time.Minute+30*time.Second, cfg.LockTTL())
}

type fakeVersioner struct {
	v   string
	err error
}

func (f fakeVersioner) Version(context.Context) (string, error) { return f.v, f.err }

type fakePinger struct{ err error }

func (f fakePinger) Ping(context.Context) error { return f.err }

func TestCheck_OK(t *testing.T) {
	dir := t.TempDir()
	cfg, err := GetConfig()
	require.NoError(t, err)
	cfg.Syft.WorkDir = filepath.Join(dir, "work")
	cfg.Store.Backend = "redis"

	err = Check(context.Background(), cfg, fakeVersioner{v: "0.1.0-alpha.55"}, fakePinger{}, nil)
	require.NoError(t, err)
}

func TestCheck_SyftNotExecable(t *testing.T) {
	cfg, err := GetConfig()
	require.NoError(t, err)
	cfg.Syft.WorkDir = t.TempDir()
	cfg.Store.Backend = "memory"

	err = Check(context.Background(), cfg, fakeVersioner{err: errors.New("no such file")}, nil, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not exec-able")
}

func TestCheck_RedisUnreachable(t *testing.T) {
	cfg, err := GetConfig()
	require.NoError(t, err)
	cfg.Syft.WorkDir = t.TempDir()
	cfg.Store.Backend = "redis"

	err = Check(context.Background(), cfg, fakeVersioner{v: "v"}, fakePinger{err: errors.New("connection refused")}, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "redis not reachable")
}

// A Dependency-Track that is down or rejects the key must not stop the adapter.
// If it exited, it would not come back when Dependency-Track does.
func TestCheck_DependencyTrackDownDoesNotStopStartup(t *testing.T) {
	cases := []struct {
		name    string
		status  int // 0 means nothing is listening
		wantLog string
	}{
		{"unreachable", 0, "Dependency-Track is not available"},
		{"server error", http.StatusBadGateway, "Dependency-Track is not available"},
		{"wrong key", http.StatusUnauthorized, "Dependency-Track rejected the API key"},
		{"forbidden key", http.StatusForbidden, "Dependency-Track rejected the API key"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			logs := captureLogs(t)
			client := dtrackAnswering(t, tc.status)
			cfg, err := GetConfig()
			require.NoError(t, err)
			cfg.Syft.WorkDir = t.TempDir()
			cfg.Store.Backend = "memory"
			cfg.DTrack.URL = "http://dtrack.example"

			require.NoError(t, Check(context.Background(), cfg, nil, nil, client))
			assert.Contains(t, logs.String(), tc.wantLog)
		})
	}
}

func captureLogs(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })
	return &buf
}

// dtrackAnswering returns a client for a server that always answers with status,
// or for a closed port when status is 0.
func dtrackAnswering(t *testing.T, status int) dtrack.Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
	}))
	if status == 0 {
		srv.Close()
	} else {
		t.Cleanup(srv.Close)
	}
	return dtrack.NewClient(dtrack.Config{BaseURL: srv.URL, APIKey: "k", Timeout: 5 * time.Second})
}

func TestSweepStaleWorkDirs(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "scan-abc"), 0o700))
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "scan-def"), 0o700))
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "keep"), 0o700))

	require.NoError(t, SweepStaleWorkDirs(dir))

	_, err := os.Stat(filepath.Join(dir, "scan-abc"))
	assert.True(t, os.IsNotExist(err))
	_, err = os.Stat(filepath.Join(dir, "scan-def"))
	assert.True(t, os.IsNotExist(err))
	_, err = os.Stat(filepath.Join(dir, "keep"))
	assert.NoError(t, err, "non scan-* dirs must be preserved")
}

func TestSweepStaleWorkDirs_MissingDirIsNoError(t *testing.T) {
	require.NoError(t, SweepStaleWorkDirs(filepath.Join(t.TempDir(), "does-not-exist")))
}
