package queue

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/container-registry/dependencytrack-harbor-adapter/pkg/etc"
	"github.com/container-registry/dependencytrack-harbor-adapter/pkg/harbor"
	"github.com/container-registry/dependencytrack-harbor-adapter/pkg/http/api"
	"github.com/container-registry/dependencytrack-harbor-adapter/pkg/job"
)

type capturingController struct {
	gotDeadline bool
	deadline    time.Time
}

func (c *capturingController) Scan(ctx context.Context, _ job.ScanJobKey, _ *harbor.ScanRequest) error {
	c.deadline, c.gotDeadline = ctx.Deadline()
	return nil
}

// TestRunJobBoundsScanByDeadline proves the whole job (pull + scan) is bounded by a
// deadline. Before the fix, controller.Scan received context.Background() straight
// from main, so an unbounded registry pull could wedge the (single) worker goroutine
// forever. runJob must hand controller.Scan a context whose deadline is ~lockTTL out.
func TestRunJobBoundsScanByDeadline(t *testing.T) {
	const lockTTL = 90 * time.Second
	ctrl := &capturingController{}
	w := &worker{lockTTL: lockTTL, controller: ctrl}

	before := time.Now()
	err := w.runJob(context.Background(), Job{})
	require.NoError(t, err)

	require.True(t, ctrl.gotDeadline, "controller.Scan must receive a context with a deadline (unbounded pull would otherwise wedge the worker)")
	remaining := time.Until(ctrl.deadline)
	assert.Greater(t, remaining, lockTTL-5*time.Second, "deadline must be ~lockTTL out")
	assert.LessOrEqual(t, remaining, lockTTL, "deadline must not exceed lockTTL")
	assert.WithinDuration(t, before.Add(lockTTL), ctrl.deadline, 5*time.Second)
}

// countingController records every job key it is asked to scan.
type countingController struct {
	mu   sync.Mutex
	keys []job.ScanJobKey
}

func (c *countingController) Scan(_ context.Context, key job.ScanJobKey, _ *harbor.ScanRequest) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.keys = append(c.keys, key)
	return nil
}

func (c *countingController) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.keys)
}

func newTestRedis(t *testing.T) (*miniredis.Miniredis, *redis.Client) {
	t.Helper()
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })
	return mr, rdb
}

// TestEnqueueBeforeWorkerStartsStillRuns is the regression pin for the move off
// Redis Pub/Sub. Publish drops a message when nobody is subscribed, so a job
// accepted during a worker restart was silently lost: the store record stayed
// Queued and Harbor 302-polled it until the TTL. With a list the entry waits.
func TestEnqueueBeforeWorkerStartsStillRuns(t *testing.T) {
	_, rdb := newTestRedis(t)
	const ns = "test.ns"

	enq := NewEnqueuer(etc.JobQueue{Namespace: ns}, rdb, noopStore{}).(*enqueuer)
	j := Job{Name: scanArtifactJobName, Key: job.ScanJobKey{ID: "job-1", MIMEType: api.MimeTypeSecuritySBOMReport, MediaType: api.MediaTypeSPDX}, Args: Args{ScanRequest: &harbor.ScanRequest{}}}
	require.NoError(t, enq.enqueue(context.Background(), j, jobpkgScanJob(j)))

	// No worker was running at enqueue time; start one only now.
	ctrl := &countingController{}
	w := NewWorker(etc.JobQueue{Namespace: ns, WorkerConcurrency: 1}, time.Minute, rdb, ctrl)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w.Start(ctx)
	t.Cleanup(w.Stop)

	require.Eventually(t, func() bool { return ctrl.count() == 1 }, 10*time.Second, 20*time.Millisecond,
		"a job enqueued while no worker was listening must still be picked up")
	assert.Equal(t, "job-1", ctrl.keys[0].ID)
}

// TestBacklogLargerThanPubSubBufferIsNotDropped pins the second Pub/Sub failure
// mode: go-redis's PubSub.Channel() buffers 100 messages and discards the rest
// while the reader loop is busy scanning. A list has no such bound.
func TestBacklogLargerThanPubSubBufferIsNotDropped(t *testing.T) {
	_, rdb := newTestRedis(t)
	const ns = "test.ns"
	const jobs = 150 // > go-redis's 100-message Channel() buffer

	enq := NewEnqueuer(etc.JobQueue{Namespace: ns}, rdb, noopStore{}).(*enqueuer)
	for i := 0; i < jobs; i++ {
		j := Job{Name: scanArtifactJobName, Key: job.ScanJobKey{ID: fmt.Sprintf("job-%d", i), MIMEType: api.MimeTypeSecuritySBOMReport, MediaType: api.MediaTypeSPDX}, Args: Args{ScanRequest: &harbor.ScanRequest{}}}
		require.NoError(t, enq.enqueue(context.Background(), j, jobpkgScanJob(j)))
	}

	ctrl := &countingController{}
	w := NewWorker(etc.JobQueue{Namespace: ns, WorkerConcurrency: 2}, time.Minute, rdb, ctrl)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w.Start(ctx)
	t.Cleanup(w.Stop)

	require.Eventually(t, func() bool { return ctrl.count() == jobs }, 30*time.Second, 50*time.Millisecond,
		"every enqueued job must be delivered; got %d of %d", ctrl.count(), jobs)
}

// TestQueueIsFIFO pins that the producer and consumer use opposite ends of the
// list. RPUSH with BRPOP would take from the same end, making the queue a LIFO
// stack: under a steady arrival rate the oldest scan is never reached, and
// Harbor polls it until the TTL. Single worker so the order observed is the
// order dequeued.
func TestQueueIsFIFO(t *testing.T) {
	_, rdb := newTestRedis(t)
	const ns = "test.ns"
	const jobs = 10

	enq := NewEnqueuer(etc.JobQueue{Namespace: ns}, rdb, noopStore{}).(*enqueuer)
	for i := 0; i < jobs; i++ {
		j := Job{
			Name: scanArtifactJobName,
			Key:  job.ScanJobKey{ID: fmt.Sprintf("job-%d", i), MIMEType: api.MimeTypeSecuritySBOMReport, MediaType: api.MediaTypeSPDX},
			Args: Args{ScanRequest: &harbor.ScanRequest{}},
		}
		require.NoError(t, enq.enqueue(context.Background(), j, jobpkgScanJob(j)))
	}

	ctrl := &countingController{}
	w := NewWorker(etc.JobQueue{Namespace: ns, WorkerConcurrency: 1}, time.Minute, rdb, ctrl)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w.Start(ctx)
	t.Cleanup(w.Stop)

	require.Eventually(t, func() bool { return ctrl.count() == jobs }, 30*time.Second, 20*time.Millisecond)

	ctrl.mu.Lock()
	defer ctrl.mu.Unlock()
	for i, k := range ctrl.keys {
		assert.Equal(t, fmt.Sprintf("job-%d", i), k.ID, "job %d was dequeued out of order (queue is not FIFO)", i)
	}
}

// TestStopIsBoundedWhileScanning pins that SIGTERM is not held hostage by an
// in-flight scan. Stop() waits on the worker WaitGroup, and a worker mid-scan
// does not return to the consume loop until runJob finishes -- up to the full
// LockTTL. Without a bound, shutdown stalls until the orchestrator SIGKILLs.
func TestStopIsBoundedWhileScanning(t *testing.T) {
	_, rdb := newTestRedis(t)
	const ns = "test.ns"

	enq := NewEnqueuer(etc.JobQueue{Namespace: ns}, rdb, noopStore{}).(*enqueuer)
	j := Job{
		Name: scanArtifactJobName,
		Key:  job.ScanJobKey{ID: "slow", MIMEType: api.MimeTypeSecuritySBOMReport, MediaType: api.MediaTypeSPDX},
		Args: Args{ScanRequest: &harbor.ScanRequest{}},
	}
	require.NoError(t, enq.enqueue(context.Background(), j, jobpkgScanJob(j)))

	started := make(chan struct{})
	ctrl := &blockingController{started: started, release: make(chan struct{})}
	// LockTTL an hour out: without the Stop() bound the test would hang here.
	w := NewWorker(etc.JobQueue{Namespace: ns, WorkerConcurrency: 1}, time.Hour, rdb, ctrl)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w.Start(ctx)

	select {
	case <-started:
	case <-time.After(20 * time.Second):
		t.Fatal("scan never started")
	}

	done := make(chan struct{})
	go func() { w.Stop(); close(done) }()
	select {
	case <-done:
	case <-time.After(stopTimeout + 15*time.Second):
		t.Fatal("Stop() did not return within its own timeout while a scan was in flight")
	}
	close(ctrl.release)
}

// blockingController parks inside Scan until released, but honors ctx
// cancellation the way controller.Scan does through the syft subprocess.
type blockingController struct {
	startOnce sync.Once
	started   chan struct{}
	release   chan struct{}
}

func (c *blockingController) Scan(ctx context.Context, _ job.ScanJobKey, _ *harbor.ScanRequest) error {
	c.startOnce.Do(func() { close(c.started) })
	select {
	case <-c.release:
	case <-ctx.Done():
	}
	return nil
}

// TestInFlightJobSurvivesWorkerCrash pins the BLMOVE processing-list recovery:
// a payload a crashed worker left parked on the processing list (dequeued, never
// completed) must be requeued and run by the next Start. With BLPOP the dequeue
// deleted the only copy, so a crash mid-scan lost the job and Harbor polled the
// Queued record until its TTL.
func TestInFlightJobSurvivesWorkerCrash(t *testing.T) {
	_, rdb := newTestRedis(t)
	const ns = "test.ns"

	j := Job{Name: scanArtifactJobName, Key: job.ScanJobKey{ID: "crashed-job", MIMEType: api.MimeTypeSecuritySBOMReport, MediaType: api.MediaTypeSPDX}, Args: Args{ScanRequest: &harbor.ScanRequest{}}}
	payload, err := json.Marshal(j)
	require.NoError(t, err)
	// Simulate the crash aftermath directly: the payload sits on the processing
	// list, exactly where BLMOVE parks it between dequeue and completion.
	require.NoError(t, rdb.RPush(context.Background(), redisProcessingList(ns), payload).Err())

	ctrl := &countingController{}
	w := NewWorker(etc.JobQueue{Namespace: ns, WorkerConcurrency: 1}, time.Minute, rdb, ctrl)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w.Start(ctx)
	t.Cleanup(w.Stop)

	require.Eventually(t, func() bool { return ctrl.count() == 1 }, 10*time.Second, 20*time.Millisecond,
		"a job left in-flight by a crashed worker must be requeued and run")
	assert.Equal(t, "crashed-job", ctrl.keys[0].ID)

	// The completed job must be acknowledged off the processing list, or the
	// next restart would run it a third time.
	require.Eventually(t, func() bool {
		n, err := rdb.LLen(context.Background(), redisProcessingList(ns)).Result()
		return err == nil && n == 0
	}, 5*time.Second, 20*time.Millisecond, "completed jobs must be removed from the processing list")
}

// TestRequeuedJobRunsDespiteItsOldLock is the crash as it really happens: the
// worker dies holding the job lock, so Redis has both the parked payload and the
// lock when the next Start runs. A requeue that keeps the lock gets the job
// skipped as a duplicate and acknowledged, and Harbor polls a Pending record
// until its TTL.
func TestRequeuedJobRunsDespiteItsOldLock(t *testing.T) {
	_, rdb := newTestRedis(t)
	const ns = "test.ns"
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	j := Job{Name: scanArtifactJobName, Key: job.ScanJobKey{ID: "crashed-job", MIMEType: api.MimeTypeSecuritySBOMReport, MediaType: api.MediaTypeSPDX}, Args: Args{ScanRequest: &harbor.ScanRequest{}}}
	payload, err := json.Marshal(j)
	require.NoError(t, err)
	require.NoError(t, rdb.RPush(ctx, redisProcessingList(ns), payload).Err())
	require.NoError(t, rdb.SetNX(ctx, redisLockKey(ns, j.ID()), "", time.Hour).Err())
	// A lock with no parked payload is not an orphan and must be left alone.
	otherLock := redisLockKey(ns, "other-job")
	require.NoError(t, rdb.SetNX(ctx, otherLock, "", time.Hour).Err())

	ctrl := &countingController{}
	w := NewWorker(etc.JobQueue{Namespace: ns, WorkerConcurrency: 1}, time.Minute, rdb, ctrl)
	w.Start(ctx)
	t.Cleanup(w.Stop)

	require.Eventually(t, func() bool { return ctrl.count() == 1 }, 5*time.Second, 20*time.Millisecond,
		"a requeued job must run even though the crashed worker left its lock behind")
	held, err := rdb.Exists(ctx, otherLock).Result()
	require.NoError(t, err)
	assert.EqualValues(t, 1, held, "only locks of requeued jobs may be released")
}

// failCommand makes one Redis command fail until it is healed.
type failCommand struct {
	name   string
	healed atomic.Bool
}

func (f *failCommand) DialHook(next redis.DialHook) redis.DialHook { return next }

func (f *failCommand) ProcessHook(next redis.ProcessHook) redis.ProcessHook {
	return func(ctx context.Context, cmd redis.Cmder) error {
		if cmd.Name() == f.name && !f.healed.Load() {
			err := errors.New("redis: connection lost")
			cmd.SetErr(err)
			return err
		}
		return next(ctx, cmd)
	}
}

func (f *failCommand) ProcessPipelineHook(next redis.ProcessPipelineHook) redis.ProcessPipelineHook {
	return next
}

// TestOrphansStayParkedWhenALockIsNotReleased: a payload requeued with its old
// lock is skipped and acknowledged, which loses the job. When a lock cannot be
// released the payload must stay on the processing list for the next Start.
func TestOrphansStayParkedWhenALockIsNotReleased(t *testing.T) {
	for _, command := range []string{"lrange", "del"} {
		t.Run(command, func(t *testing.T) {
			_, rdb := newTestRedis(t)
			const ns = "test.ns"
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			j := Job{Name: scanArtifactJobName, Key: job.ScanJobKey{ID: "crashed-job", MIMEType: api.MimeTypeSecuritySBOMReport, MediaType: api.MediaTypeSPDX}, Args: Args{ScanRequest: &harbor.ScanRequest{}}}
			payload, err := json.Marshal(j)
			require.NoError(t, err)
			require.NoError(t, rdb.RPush(ctx, redisProcessingList(ns), payload).Err())
			require.NoError(t, rdb.SetNX(ctx, redisLockKey(ns, j.ID()), "", time.Hour).Err())

			fault := &failCommand{name: command}
			rdb.AddHook(fault)
			ctrl := &countingController{}
			w := NewWorker(etc.JobQueue{Namespace: ns, WorkerConcurrency: 1}, time.Minute, rdb, ctrl)
			w.(*worker).requeueOrphans(ctx)

			assert.EqualValues(t, 0, rdb.LLen(ctx, redisJobList(ns)).Val(), "a job that may still be locked must not be requeued")
			assert.EqualValues(t, 1, rdb.LLen(ctx, redisProcessingList(ns)).Val(), "the payload must stay parked")

			fault.healed.Store(true)
			w.Start(ctx)
			t.Cleanup(w.Stop)
			require.Eventually(t, func() bool { return ctrl.count() == 1 }, 5*time.Second, 20*time.Millisecond,
				"the next start must run the parked job")
		})
	}
}

// noopStore satisfies persistence.Store for the enqueue path; these tests care
// only about the queue transport, not the store.
type noopStore struct{}

func (noopStore) Create(context.Context, job.ScanJob) error { return nil }
func (noopStore) Get(context.Context, job.ScanJobKey) (*job.ScanJob, error) {
	return nil, nil
}

func (noopStore) UpdateStatus(context.Context, job.ScanJobKey, job.ScanJobStatus, ...string) error {
	return nil
}
func (noopStore) Finish(context.Context, job.ScanJobKey, json.RawMessage) error { return nil }
func (noopStore) FailIfQueued(context.Context, job.ScanJobKey, string) error    { return nil }

func jobpkgScanJob(j Job) job.ScanJob {
	return job.ScanJob{Key: j.Key, Status: job.Queued}
}
