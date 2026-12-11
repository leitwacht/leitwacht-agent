package enforcer

import (
	"context"
	"errors"
	"io/fs"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// Regression tests for leaked cgroup links and eBPF collections. An open
// bpf_link outlives its cgroup and keeps the program, and through it the
// per-netns maps, alive; the fake platform counts open links and handles so
// every ordering below can assert that none is left once everything is gone.

const (
	leakTestSandboxB  = "sandbox-b-123456abcdef"
	leakTestSiblingID = "sibling-leak-0000000"
)

type leakRig struct {
	mgr       *Manager
	fp        *fakePlatform
	sandbox   string
	build     string
	sandboxID string
}

func newLeakRig(t *testing.T, grace time.Duration) *leakRig {
	t.Helper()

	sandboxCgroup, buildCgroup, _ := makePodCgroupTree(t)
	fp := &fakePlatform{
		netnsByPID: map[int]uint64{
			testSandboxPID: testSharedNetnsIno,
			testBuildPID:   testSharedNetnsIno,
			300:            testSharedNetnsIno,
		},
	}

	mgr := NewManager(testLogger(), 32, []string{testUnroutableUpstream}, nil, fp, CredwatchConfig{}, ProcMemConfig{})
	mgr.NetnsGrace = grace

	t.Cleanup(func() { mgr.DetachAll() })

	return &leakRig{mgr: mgr, fp: fp, sandbox: sandboxCgroup, build: buildCgroup, sandboxID: testSandboxID}
}

func (r *leakRig) sandboxInfo(id string) PodSandboxInfo {
	return PodSandboxInfo{PodUID: testPodUID, SandboxID: id, PID: testSandboxPID, CgroupPath: r.sandbox}
}

func (r *leakRig) attachBuild(t *testing.T, id string) {
	t.Helper()

	_, err := r.mgr.Attach(context.Background(),
		ContainerInfo{ContainerID: id, ProjectPath: "test/project", CgroupPath: r.build},
		testBuildPID, testPolicy("audit"))
	if err != nil {
		t.Fatalf("Attach(%s): %v", id, err)
	}
}

// assertNoLeak waits (the grace timer runs in a goroutine) for every link
// and eBPF handle to be closed.
func assertNoLeak(t *testing.T, fp *fakePlatform) {
	t.Helper()

	deadline := time.Now().Add(3 * time.Second)

	for time.Now().Before(deadline) {
		if fp.openLinks.Load() == 0 && fp.openHandles.Load() == 0 {
			return
		}

		time.Sleep(5 * time.Millisecond)
	}

	t.Fatalf("leak: open cgroup links = %d, open eBPF handles = %d (want 0, 0)",
		fp.openLinks.Load(), fp.openHandles.Load())
}

func refcountOf(m *Manager) int {
	rc, _, _, _ := netnsState(m)

	return rc
}

func TestLinkLeak_SandboxContainerLifecycle(t *testing.T) {
	for _, grace := range []time.Duration{0, 20 * time.Millisecond} {
		r := newLeakRig(t, grace)

		if err := r.mgr.AttachPodSandbox(r.sandboxInfo(testSandboxID)); err != nil {
			t.Fatal(err)
		}

		r.attachBuild(t, testBuildID)
		r.mgr.Detach(testBuildID)
		r.mgr.DetachPodSandbox(testPodUID, testSandboxID)

		assertNoLeak(t, r.fp)
	}
}

func TestLinkLeak_SandboxDiesBeforeContainer(t *testing.T) {
	r := newLeakRig(t, 0)

	if err := r.mgr.AttachPodSandbox(r.sandboxInfo(testSandboxID)); err != nil {
		t.Fatal(err)
	}

	r.attachBuild(t, testBuildID)
	r.mgr.DetachPodSandbox(testPodUID, testSandboxID)
	r.mgr.DetachPodSandbox(testPodUID, testSandboxID) // duplicate die must not double-release
	r.mgr.Detach(testBuildID)

	assertNoLeak(t, r.fp)
}

func TestLinkLeak_ContainerBeforeSandbox(t *testing.T) {
	r := newLeakRig(t, 0)

	// Container first: per-container link on a context without a pod link.
	r.attachBuild(t, testBuildID)

	if err := r.mgr.AttachPodSandbox(r.sandboxInfo(testSandboxID)); err != nil {
		t.Fatal(err)
	}

	r.mgr.Detach(testBuildID)
	r.mgr.DetachPodSandbox(testPodUID, testSandboxID)

	assertNoLeak(t, r.fp)
}

func TestLinkLeak_DuplicateSandboxStartSequential(t *testing.T) {
	r := newLeakRig(t, 0)

	for range 3 {
		if err := r.mgr.AttachPodSandbox(r.sandboxInfo(testSandboxID)); err != nil {
			t.Fatal(err)
		}
	}

	if got := refcountOf(r.mgr); got != 1 {
		t.Fatalf("refcount after duplicate starts = %d, want 1", got)
	}

	r.mgr.DetachPodSandbox(testPodUID, testSandboxID)

	assertNoLeak(t, r.fp)
}

// TestLinkLeak_DuplicateSandboxStartConcurrent: recovery and the live event
// both deliver pod_sandbox_start for one sandbox. Both pass the "already
// attached?" check before either has linked, so both attach; the second link
// used to overwrite the first, which was never closed (and the refcount was
// taken twice, so the context never tore down).
func TestLinkLeak_DuplicateSandboxStartConcurrent(t *testing.T) {
	r := newLeakRig(t, 0)

	var calls atomic.Int32

	entered := make(chan struct{})
	release := make(chan struct{})

	r.fp.attachHook = func(string) {
		if calls.Add(1) == 1 {
			close(entered)
			<-release
		}
	}

	var wg sync.WaitGroup

	wg.Add(2)

	go func() {
		defer wg.Done()

		_ = r.mgr.AttachPodSandbox(r.sandboxInfo(testSandboxID))
	}()

	<-entered // first attach is in flight, holding no link yet

	go func() {
		defer wg.Done()

		_ = r.mgr.AttachPodSandbox(r.sandboxInfo(testSandboxID))
	}()

	// Let the second attach run to completion, then the first.
	deadline := time.Now().Add(2 * time.Second)
	for calls.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}

	time.Sleep(20 * time.Millisecond)
	close(release)
	wg.Wait()

	if got := r.fp.openLinks.Load(); got != 1 {
		t.Fatalf("open links after duplicate concurrent start = %d, want exactly the one live pod link", got)
	}

	r.mgr.DetachPodSandbox(testPodUID, testSandboxID)

	assertNoLeak(t, r.fp)
}

func TestLinkLeak_SandboxChangedReplacement(t *testing.T) {
	r := newLeakRig(t, 0)

	for _, id := range []string{testSandboxID, leakTestSandboxB, "sandbox-c-123456abcdef"} {
		if err := r.mgr.AttachPodSandbox(r.sandboxInfo(id)); err != nil {
			t.Fatal(err)
		}
	}

	if got := r.fp.openLinks.Load(); got != 1 {
		t.Fatalf("open links after replacements = %d, want 1", got)
	}

	r.mgr.DetachPodSandbox(testPodUID, "sandbox-c-123456abcdef")

	assertNoLeak(t, r.fp)
}

// TestLinkLeak_SandboxReplacedAfterDieWithinGrace: the old sandbox died (its
// reference released, context waiting out NetnsGrace) and the replacement
// reuses the netns inode. The replacement used to release the old sandbox's
// reference a second time, leaving the live pod with no reference, so the
// grace timer tore the context down under the running pod.
func TestLinkLeak_SandboxReplacedAfterDieWithinGrace(t *testing.T) {
	r := newLeakRig(t, 150*time.Millisecond)

	if err := r.mgr.AttachPodSandbox(r.sandboxInfo(testSandboxID)); err != nil {
		t.Fatal(err)
	}

	r.mgr.DetachPodSandbox(testPodUID, testSandboxID)

	if err := r.mgr.AttachPodSandbox(r.sandboxInfo(leakTestSandboxB)); err != nil {
		t.Fatal(err)
	}

	if got := refcountOf(r.mgr); got != 1 {
		t.Fatalf("refcount after replacement of a dead sandbox = %d, want 1 (the live sandbox)", got)
	}

	time.Sleep(300 * time.Millisecond) // old grace timer fires

	if _, _, _, ok := netnsState(r.mgr); !ok {
		t.Fatal("grace timer tore the context down under a live sandbox")
	}

	r.mgr.DetachPodSandbox(testPodUID, leakTestSandboxB)

	assertNoLeak(t, r.fp)
}

// TestLinkLeak_PodLinkRacesGraceTeardown: the context is waiting out its
// grace period when a new sandbox attaches to it; the timer fires while the
// pod-level attach is in flight. The link created afterwards used to be
// stored on the dead context and never closed.
func TestLinkLeak_PodLinkRacesGraceTeardown(t *testing.T) {
	r := newLeakRig(t, 30*time.Millisecond)

	if err := r.mgr.AttachPodSandbox(r.sandboxInfo(testSandboxID)); err != nil {
		t.Fatal(err)
	}

	var calls atomic.Int32

	entered := make(chan struct{})
	release := make(chan struct{})

	r.fp.attachHook = func(string) {
		if calls.Add(1) == 1 {
			close(entered)
			<-release
		}
	}

	r.mgr.DetachPodSandbox(testPodUID, testSandboxID) // refcount 0, grace timer armed

	done := make(chan error, 1)

	go func() { done <- r.mgr.AttachPodSandbox(r.sandboxInfo(leakTestSandboxB)) }()

	<-entered

	// Wait for the grace timer to tear the old context down.
	deadline := time.Now().Add(2 * time.Second)
	for r.fp.openHandles.Load() != 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}

	close(release)

	if err := <-done; err != nil {
		t.Fatalf("AttachPodSandbox: %v", err)
	}

	r.mgr.DetachPodSandbox(testPodUID, leakTestSandboxB)

	assertNoLeak(t, r.fp)
}

// TestLinkLeak_ContainerLinkRacesGraceTeardown is the per-container variant.
func TestLinkLeak_ContainerLinkRacesGraceTeardown(t *testing.T) {
	r := newLeakRig(t, 30*time.Millisecond)

	// No pod link: containers attach per-container.
	r.attachBuild(t, testBuildID)

	var calls atomic.Int32

	entered := make(chan struct{})
	release := make(chan struct{})

	r.fp.attachHook = func(string) {
		if calls.Add(1) == 1 {
			close(entered)
			<-release
		}
	}

	r.mgr.Detach(testBuildID) // grace timer armed

	done := make(chan error, 1)

	go func() {
		_, err := r.mgr.Attach(context.Background(),
			ContainerInfo{ContainerID: "second-container-0001", ProjectPath: "test/project", CgroupPath: r.build},
			testBuildPID, testPolicy("audit"))
		done <- err
	}()

	<-entered

	deadline := time.Now().Add(2 * time.Second)
	for r.fp.openHandles.Load() != 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}

	close(release)

	err := <-done
	if err != nil && !errors.Is(err, errNetnsGone) {
		t.Fatalf("Attach: %v", err)
	}

	r.mgr.Detach("second-container-0001")

	assertNoLeak(t, r.fp)
}

func TestLinkLeak_DetachDuringAttach(t *testing.T) {
	r := newLeakRig(t, 0)

	entered := make(chan struct{})
	release := make(chan struct{})

	var once sync.Once

	r.fp.attachHook = func(string) {
		once.Do(func() {
			close(entered)
			<-release
		})
	}

	done := make(chan struct{})

	go func() {
		defer close(done)

		_, _ = r.mgr.Attach(context.Background(),
			ContainerInfo{ContainerID: testBuildID, ProjectPath: "test/project", CgroupPath: r.build},
			testBuildPID, testPolicy("audit"))
	}()

	<-entered

	// The die event lands while the attach is in flight: Detach sees only
	// the nil placeholder.
	r.mgr.Detach(testBuildID)
	close(release)
	<-done

	if r.mgr.IsEnforced(testBuildID) {
		t.Fatal("container that died mid-attach is still enforced")
	}

	assertNoLeak(t, r.fp)
}

func TestLinkLeak_GraceReuseChurn(t *testing.T) {
	r := newLeakRig(t, 40*time.Millisecond)

	for i := range 6 {
		sb := []string{testSandboxID, leakTestSandboxB}[i%2]

		if err := r.mgr.AttachPodSandbox(r.sandboxInfo(sb)); err != nil {
			t.Fatal(err)
		}

		r.attachBuild(t, testBuildID)
		r.mgr.Detach(testBuildID)
		r.mgr.DetachPodSandbox(testPodUID, sb)
		time.Sleep(time.Duration(i*10) * time.Millisecond) // die events inside and outside the grace window
	}

	assertNoLeak(t, r.fp)
}

func TestLinkLeak_DetachAll(t *testing.T) {
	r := newLeakRig(t, time.Hour)

	if err := r.mgr.AttachPodSandbox(r.sandboxInfo(testSandboxID)); err != nil {
		t.Fatal(err)
	}

	r.attachBuild(t, testBuildID)

	// A second, per-container context (no pod link).
	r.fp.netnsByPID[400] = 4242

	_, err := r.mgr.Attach(context.Background(),
		ContainerInfo{ContainerID: "docker-container-0001", ProjectPath: "p/q", CgroupPath: "/sys/fs/cgroup/docker/x"},
		400, testPolicy("audit"))
	if err != nil {
		t.Fatal(err)
	}

	// One context mid-grace (refcount 0, timer pending).
	r.fp.netnsByPID[500] = 5252

	_, err = r.mgr.Attach(context.Background(),
		ContainerInfo{ContainerID: "docker-container-0002", ProjectPath: "p/q", CgroupPath: "/sys/fs/cgroup/docker/y"},
		500, testPolicy("audit"))
	if err != nil {
		t.Fatal(err)
	}

	r.mgr.Detach("docker-container-0002")

	r.mgr.DetachAll()

	assertNoLeak(t, r.fp)
}

func TestLinkLeak_Backstop(t *testing.T) {
	r := newBackstopManager(t, false, longGrace, 0)

	fireBackstop(r.mgr)

	assertNoLeak(t, r.fp)
}

func TestLinkLeak_BackstopThenLateBuild(t *testing.T) {
	r := newBackstopManager(t, false, longGrace, 0)

	fireBackstop(r.mgr)

	r.mgr.ObservePodBuild(backstopMeta())

	if _, err := r.mgr.Attach(context.Background(),
		ContainerInfo{ContainerID: testBuildID, ProjectPath: "test/project", CgroupPath: "/sys/fs/cgroup/x/build"},
		testBuildPID, testPolicy("audit")); err != nil {
		t.Fatal(err)
	}

	r.mgr.Detach(testBuildID)
	r.mgr.DetachPodSandbox(testPodUID, testSandboxID)

	assertNoLeak(t, r.fp)
}

// stablePlatform gives cgroup IDs a stable identity per path and lets a test
// make a path vanish, as a deleted pod cgroup does.
type stablePlatform struct {
	*fakePlatform
	mu   sync.Mutex
	gone map[string]bool
	// failWith, when set, is returned for every path (EACCES/EIO style).
	failWith error
}

func (s *stablePlatform) CgroupID(p string) (uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.failWith != nil {
		return 0, s.failWith
	}

	if s.gone[p] {
		return 0, &fs.PathError{Op: "stat", Path: p, Err: syscall.ENOENT}
	}

	var h uint64 = 1469598103934665603
	for _, c := range []byte(p) {
		h = (h ^ uint64(c)) * 1099511628211
	}

	return h, nil
}

// TestLinkLeak_LostSandboxDieIsReaped: the pod_sandbox_die event never
// arrives (dropped under backpressure). The periodic sweep notices the pod
// cgroup is gone and releases the sandbox.
func TestLinkLeak_LostSandboxDieIsReaped(t *testing.T) {
	sandboxCgroup, buildCgroup, podCgroup := makePodCgroupTree(t)
	fp := &fakePlatform{netnsByPID: map[int]uint64{testSandboxPID: testSharedNetnsIno, testBuildPID: testSharedNetnsIno}}
	sp := &stablePlatform{fakePlatform: fp, gone: map[string]bool{}}

	mgr := NewManager(testLogger(), 32, []string{testUnroutableUpstream}, nil, sp, CredwatchConfig{}, ProcMemConfig{})
	mgr.NetnsGrace = 0

	t.Cleanup(func() { mgr.DetachAll() })

	err := mgr.AttachPodSandbox(PodSandboxInfo{PodUID: testPodUID, SandboxID: testSandboxID, PID: testSandboxPID, CgroupPath: sandboxCgroup})
	if err != nil {
		t.Fatal(err)
	}

	// The build container attaches and dies normally; the sandbox's die is
	// never delivered (the measured bug: a pause TaskExit routed as a plain
	// die finds no enforcer).
	_, err = mgr.Attach(context.Background(),
		ContainerInfo{ContainerID: testBuildID, ProjectPath: "test/project", CgroupPath: buildCgroup},
		testBuildPID, testPolicy("audit"))
	if err != nil {
		t.Fatal(err)
	}

	mgr.Detach(testSandboxID) // plain die for the sandbox ID: no enforcer, no-op
	mgr.Detach(testBuildID)

	// A live pod is never reaped.
	for range 3 {
		if n := mgr.ReapStalePodSandboxes(); n != 0 {
			t.Fatalf("reaped %d live sandboxes", n)
		}
	}

	sp.mu.Lock()
	sp.gone[podCgroup] = true
	sp.mu.Unlock()

	if n := mgr.ReapStalePodSandboxes(); n != 0 {
		t.Fatalf("first miss reaped %d sandboxes, want 0 (debounce)", n)
	}

	if n := mgr.ReapStalePodSandboxes(); n != 1 {
		t.Fatalf("second miss reaped %d sandboxes, want 1", n)
	}

	assertNoLeak(t, fp)

	if netnsCount(mgr) != 0 {
		t.Fatalf("netns contexts = %d after reaping, want 0", netnsCount(mgr))
	}
}

// TestLinkLeak_ReaperIgnoresNonENOENTErrors: a permission or I/O error stat'ing
// the pod cgroup says nothing about the pod and must never release it.
func TestLinkLeak_ReaperIgnoresNonENOENTErrors(t *testing.T) {
	sandboxCgroup, _, _ := makePodCgroupTree(t)
	fp := &fakePlatform{netnsByPID: map[int]uint64{testSandboxPID: testSharedNetnsIno}}
	sp := &stablePlatform{fakePlatform: fp, gone: map[string]bool{}}

	mgr := NewManager(testLogger(), 32, []string{testUnroutableUpstream}, nil, sp, CredwatchConfig{}, ProcMemConfig{})
	mgr.NetnsGrace = 0

	t.Cleanup(func() { mgr.DetachAll() })

	err := mgr.AttachPodSandbox(PodSandboxInfo{PodUID: testPodUID, SandboxID: testSandboxID, PID: testSandboxPID, CgroupPath: sandboxCgroup})
	if err != nil {
		t.Fatal(err)
	}

	for _, e := range []error{syscall.EACCES, syscall.EIO} {
		sp.mu.Lock()
		sp.failWith = &fs.PathError{Op: "stat", Path: "x", Err: e}
		sp.mu.Unlock()

		for range 4 {
			if n := mgr.ReapStalePodSandboxes(); n != 0 {
				t.Fatalf("released a sandbox on a %v stat error", e)
			}
		}
	}

	if fp.openLinks.Load() != 1 {
		t.Fatalf("pod link was closed by the reaper: open links = %d", fp.openLinks.Load())
	}
}

// TestLinkLeak_SandboxDieAfterReleaseNotReacquired: a sandbox start repeated
// after its own die must not take a reference nothing would release.
func TestLinkLeak_SandboxDieAfterReleaseNotReacquired(t *testing.T) {
	r := newLeakRig(t, time.Hour)

	if err := r.mgr.AttachPodSandbox(r.sandboxInfo(testSandboxID)); err != nil {
		t.Fatal(err)
	}

	r.mgr.DetachPodSandbox(testPodUID, testSandboxID)

	if err := r.mgr.AttachPodSandbox(r.sandboxInfo(testSandboxID)); err != nil {
		t.Fatal(err)
	}

	if got := refcountOf(r.mgr); got != 0 {
		t.Fatalf("refcount after repeated start of a dead sandbox = %d, want 0", got)
	}
}
