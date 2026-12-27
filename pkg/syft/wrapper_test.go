package syft

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/container-registry/dependencytrack-harbor-adapter/pkg/etc"
)

// fakeSyft stands in for the syft binary on a failed run. Like syft 1.51.0 it
// prints nothing at all when it is called with -q.
func fakeSyft(t *testing.T, stderr string) Wrapper {
	t.Helper()
	dir := t.TempDir()
	msg := filepath.Join(dir, "stderr.txt")
	require.NoError(t, os.WriteFile(msg, []byte(stderr), 0o600))
	bin := filepath.Join(dir, "syft")
	script := "#!/bin/sh\nfor a in \"$@\"; do [ \"$a\" = -q ] && exit 1; done\ncat '" + msg + "' >&2\nexit 1\n"
	require.NoError(t, os.WriteFile(bin, []byte(script), 0o700))
	return NewWrapper(etc.Syft{Binary: bin, WorkDir: dir})
}

func testTarget() Target {
	return Target{Ref: "registry.example:5000/library/app@sha256:abc", Username: "robot", Password: "s3cr3t-Pw"}
}

func TestGenerateFailureCarriesReason(t *testing.T) {
	w := fakeSyft(t, "[0000] ERROR could not determine source:\n"+
		"  - oci-registry: failed to get image descriptor from registry: MANIFEST_UNKNOWN: manifest unknown\n")

	_, err := w.Generate(context.Background(), testTarget(), t.TempDir())

	var sErr *Error
	require.True(t, errors.As(err, &sErr))
	assert.Equal(t, CategoryPull, sErr.Category)
	assert.Contains(t, err.Error(), "MANIFEST_UNKNOWN: manifest unknown")
}

func TestConvertFailureCarriesReason(t *testing.T) {
	w := fakeSyft(t, "[0000] ERROR failed to decode SBOM: unknown format\n")

	_, err := w.Convert(context.Background(), json.RawMessage(`{}`), t.TempDir())

	require.Error(t, err)
	assert.Contains(t, err.Error(), "failed to decode SBOM")
}

func TestGenerateFailureHidesCredentials(t *testing.T) {
	// "cm9ib3Q6czNjcjN0LVB3" is base64 of robot:s3cr3t-Pw.
	cases := map[string]struct{ stderr, secret, keep string }{
		"echoed basic header": {
			"code 500: Authorization: Basic cm9ib3Q6czNjcjN0LVB3 rejected", "cm9ib3Q6czNjcjN0LVB3", "code 500",
		},
		"plain password": {"login failed for robot with s3cr3t-Pw", "s3cr3t-Pw", "login failed for robot"},
		"echoed bearer token": {
			"code 500: authorization: bearer eyJhbGciOi.eyJzdWIiOi.c2ln-bmF0 rejected", "eyJhbGciOi", "rejected",
		},
		"userinfo in URL": {"Get \"https://other:hunter2@proxy.example/v2/\": EOF", "hunter2", "proxy.example/v2/"},
		"signed URL": {
			"Get \"https://blobs.example/x?X-Amz-Signature=c0ffee\": EOF", "c0ffee", "https://blobs.example/x",
		},
		"secret across the size limit": {
			strings.Repeat("x", 1990) + "cm9ib3Q6czNjcjN0LVB3", "cm9ib3", "xxx",
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := fakeSyft(t, tc.stderr).Generate(context.Background(), testTarget(), t.TempDir())
			require.Error(t, err)
			assert.NotContains(t, err.Error(), tc.secret)
			assert.Contains(t, err.Error(), tc.keep)
		})
	}
}

func TestGenerateFailureIsBounded(t *testing.T) {
	_, err := fakeSyft(t, strings.Repeat("x", 1<<20)).Generate(context.Background(), testTarget(), t.TempDir())
	require.Error(t, err)
	assert.Less(t, len(err.Error()), 2200)
	assert.Contains(t, err.Error(), "(truncated)")
}
