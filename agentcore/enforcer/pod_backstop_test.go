package enforcer

import (
	"context"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// longGrace keeps the real timers from ever firing during a test; tests
// trigger the backstop deterministically through fireBackstop.
const longGrace = time.Hour

func backstopMeta() PodMeta {
	return PodMeta{UID: testPodUID, Name: "manager-0", Namespace: "ci"}
}

// gatePlatform blocks one CgroupID call (the sibling attach's) until
// released, so a test can fire the backstop while PrepareNetns is in flight.
type gatePlatform struct {
	*fakePlatform
	armed   atomic.Bool
	entered chan struct{}
	release chan struct{}
}

func (g *gatePlatform) CgroupID(p string) (uint64, error) {
	if g.armed.CompareAndSwap(true, false) {
		close(g.entered)
		<-g.release
	}

	return g.fakePlatform.CgroupID(p)
}

type backstopRig struct {
	mgr         *Manager
	fp          *fakePlatform
	gate        *gatePlatform
	sandboxInfo PodSandboxInfo
}

// newBackstopManager returns a manager with a pod attached at its sandbox
// and one sibling container joined.
func newBackstopManager(t *testing.T, jobLabelled bool, grace, netnsGrace time.Duration) *backstopRig {
	t.Helper()

	sandboxCgroup, _, _ := makePodCgroupTree(t)
	fp := &fakePlatform{
		netnsByPID: map[int]uint64{
			testSandboxPID: testSharedNetnsIno,
			testBuildPID:   testSharedNetnsIno,
			300:            testSharedNetnsIno,
			301:            testSharedNetnsIno,
		},
	}
	gate := &gatePlatform{fakePlatform: fp, entered: make(chan struct{}), release: make(chan struct{})}

	mgr := NewManager(testLogger(), 32, []string{testUnroutableUpstream}, nil, gate, CredwatchConfig{}, ProcMemConfig{})
	mgr.NetnsGrace = netnsGrace
	mgr.PodJobGrace = grace

	t.Cleanup(func() { mgr.DetachAll() })

	info := PodSandboxInfo{
		PodUID: testPodUID, SandboxID: testSandboxID,
		PID: testSandboxPID, CgroupPath: sandboxCgroup,
	}

	if !mgr.ObservePodSandbox(backstopMeta(), info, jobLabelled) {
		t.Fatal("ObservePodSandbox refused a fresh sandbox")
	}

	if err := mgr.AttachPodSandbox(info); err != nil {
		t.Fatalf("AttachPodSandbox: %v", err)
	}

	skipped, err := mgr.PrepareSiblingNetns(backstopMeta(), "sibling0000000000", 300, "/sys/fs/cgroup/sib")
	if err != nil || skipped {
		t.Fatalf("PrepareSiblingNetns: skipped=%v err=%v", skipped, err)
	}

	return &backstopRig{mgr: mgr, fp: fp, gate: gate, sandboxInfo: info}
}

// fireBackstop runs the timer callback for the pod's currently armed timer
// generation, synchronously.
func fireBackstop(m *Manager) {
	m.podMu.Lock()

	var gen uint64
	if st := m.pods[testPodUID]; st != nil {
		gen = st.gen
	}
	m.podMu.Unlock()

	m.podGraceExpired(testPodUID, gen)
}

func podGen(m *Manager) uint64 {
	m.podMu.Lock()
	defer m.podMu.Unlock()

	return m.pods[testPodUID].gen
}

func netnsCount(m *Manager) int {
	m.mu.Lock()
	defer m.mu.Unlock()

	return len(m.netnsContexts)
}

// netnsState returns refcount, podRefReleased, tornDown and whether the
// shared netns context is still in the map.
func netnsState(m *Manager) (refcount int, released, tornDown, ok bool) {
	m.mu.Lock()
	defer m.mu.Unlock()

	nctx := m.netnsContexts[testSharedNetnsIno]
	if nctx == nil {
		return 0, false, false, false
	}

	return nctx.refcount, nctx.podRefReleased, nctx.tornDown, true
}

func TestBackstop_JobLabelledPodNeverDetached(t *testing.T) {
	r := newBackstopManager(t, true, longGrace, 0)

	if cls, _ := r.mgr.PodClassOf(testPodUID); cls != "job" {
		t.Fatalf("class = %q, want job", cls)
	}

	if r.mgr.PodTimerArmed(testPodUID) {
		t.Fatal("timer armed for a job-labelled pod")
	}

	fireBackstop(r.mgr) // even a forced fire must be a no-op

	if r.fp.ebpfClosed || netnsCount(r.mgr) != 1 || r.mgr.PodBackstopStats().Detached != 0 {
		t.Fatalf("job pod was detached (ebpfClosed=%v contexts=%d)", r.fp.ebpfClosed, netnsCount(r.mgr))
	}
}

func TestBackstop_UnknownPodDetachedAfterGrace(t *testing.T) {
	r := newBackstopManager(t, false, longGrace, 0)

	if cls, _ := r.mgr.PodClassOf(testPodUID); cls != "unknown" || !r.mgr.PodTimerArmed(testPodUID) {
		t.Fatalf("class = %q armed=%v, want unknown with timer", cls, r.mgr.PodTimerArmed(testPodUID))
	}

	fireBackstop(r.mgr)

	if r.mgr.PodBackstopStats().Detached != 1 || netnsCount(r.mgr) != 0 {
		t.Fatalf("detached=%d contexts=%d, want 1 and 0", r.mgr.PodBackstopStats().Detached, netnsCount(r.mgr))
	}

	if !r.fp.ebpfClosed || !r.fp.redirectRemoved {
		t.Fatalf("netns not fully torn down: ebpfClosed=%v redirectRemoved=%v", r.fp.ebpfClosed, r.fp.redirectRemoved)
	}

	if r.mgr.IsEnforced("sibling0000000000") {
		t.Fatal("sibling still enforced after backstop")
	}

	if cls, _ := r.mgr.PodClassOf(testPodUID); cls != "not_job" {
		t.Fatalf("class = %q, want not_job", cls)
	}
}

func TestBackstop_RealTimerFires(t *testing.T) {
	r := newBackstopManager(t, false, 30*time.Millisecond, 0)

	deadline := time.Now().Add(3 * time.Second)
	for r.mgr.PodBackstopStats().Detached == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}

	if r.mgr.PodBackstopStats().Detached != 1 {
		t.Fatal("armed timer never fired the backstop")
	}
}

func TestBackstop_BuildBeforeGraceCancelsTimer(t *testing.T) {
	r := newBackstopManager(t, false, longGrace, 0)
	oldGen := podGen(r.mgr)

	r.mgr.ObservePodBuild(backstopMeta())

	if r.mgr.PodTimerArmed(testPodUID) {
		t.Fatal("grace timer still armed after build container joined")
	}

	_, err := r.mgr.Attach(context.Background(),
		ContainerInfo{ContainerID: testBuildID, ProjectPath: "team/app"}, testBuildPID, testPolicy("audit"))
	if err != nil {
		t.Fatalf("Attach: %v", err)
	}

	// A callback that was already scheduled for the old generation must
	// not act.
	r.mgr.podGraceExpired(testPodUID, oldGen)

	if r.mgr.PodBackstopStats().Detached != 0 || r.fp.ebpfClosed || netnsCount(r.mgr) != 1 {
		t.Fatalf("pod with a build container was detached (detached=%d closed=%v contexts=%d)",
			r.mgr.PodBackstopStats().Detached, r.fp.ebpfClosed, netnsCount(r.mgr))
	}
}

// A build container after the backstop fully tore the pod down: the pod-level
// attach is redone first, so the build is covered at the pod cgroup rather
// than by a per-container attach after start.
func TestBackstop_BuildAfterNotJobReattachesPodAndAttaches(t *testing.T) {
	r := newBackstopManager(t, false, longGrace, 0)

	fireBackstop(r.mgr)

	if netnsCount(r.mgr) != 0 {
		t.Fatal("expected full teardown before the late build")
	}

	r.mgr.ObservePodBuild(backstopMeta())

	if cls, _ := r.mgr.PodClassOf(testPodUID); cls != "unknown" {
		t.Fatalf("class after late build = %q, want unknown (mark cleared)", cls)
	}

	r.mgr.mu.Lock()
	nctx := r.mgr.netnsContexts[testSharedNetnsIno]
	r.mgr.mu.Unlock()

	if nctx == nil || !nctx.podAttached || nctx.podCgroupLink == nil {
		t.Fatal("pod-level attach was not redone for the late build container")
	}

	e, err := r.mgr.Attach(context.Background(),
		ContainerInfo{ContainerID: testBuildID, ProjectPath: "team/app"}, testBuildPID, testPolicy("audit"))
	if err != nil || e == nil {
		t.Fatalf("late build container Attach: e=%v err=%v", e, err)
	}

	handle, _ := nctx.ebpf.(*fakeEBPFHandle)
	if handle.attachCount != 1 {
		t.Fatalf("attachCount = %d, want 1 (pod link only; build must not need a per-container attach)", handle.attachCount)
	}

	if !r.mgr.IsEnforced(testBuildID) || r.mgr.PodTimerArmed(testPodUID) {
		t.Fatal("late build not enforced or timer re-armed")
	}
}

// Same, but the netns context is still alive (within NetnsGrace): the
// sandbox's released reference is taken back, so its die releases it once.
func TestBackstop_BuildAfterNotJobWithinGraceRetakesRef(t *testing.T) {
	r := newBackstopManager(t, false, longGrace, time.Hour)

	fireBackstop(r.mgr)

	if rc, released, _, ok := netnsState(r.mgr); !ok || rc != 0 || !released {
		t.Fatalf("after backstop: refcount=%d released=%v ok=%v, want 0/true/true", rc, released, ok)
	}

	r.mgr.ObservePodBuild(backstopMeta())

	if rc, released, _, _ := netnsState(r.mgr); rc != 1 || released {
		t.Fatalf("after late build: refcount=%d released=%v, want 1/false", rc, released)
	}

	r.mgr.DetachPodSandbox(testPodUID, testSandboxID)

	if rc, _, _, _ := netnsState(r.mgr); rc != 0 {
		t.Fatalf("after die: refcount=%d, want 0", rc)
	}
}

func TestBackstop_SiblingOfNotJobPodSkipped(t *testing.T) {
	r := newBackstopManager(t, false, longGrace, 0)

	fireBackstop(r.mgr)

	skipped, err := r.mgr.PrepareSiblingNetns(backstopMeta(), "sibling1111111111", 300, "/sys/fs/cgroup/sib2")
	if err != nil || !skipped {
		t.Fatalf("PrepareSiblingNetns on not-a-job pod: skipped=%v err=%v, want skipped", skipped, err)
	}

	if r.mgr.IsEnforced("sibling1111111111") || netnsCount(r.mgr) != 0 {
		t.Fatal("skipped sibling was attached")
	}

	if r.mgr.ObservePodSandbox(backstopMeta(), r.sandboxInfo, false) {
		t.Fatal("duplicate sandbox of a not-a-job pod should not be re-attached")
	}
}

// A pod_sandbox_die after the backstop must not release the sandbox's
// reference a second time.
func TestBackstop_DieAfterBackstopNoDoubleRelease(t *testing.T) {
	r := newBackstopManager(t, false, longGrace, time.Hour)

	fireBackstop(r.mgr)
	r.mgr.DetachPodSandbox(testPodUID, testSandboxID)

	rc, _, torn, ok := netnsState(r.mgr)
	if !ok || torn {
		t.Fatalf("context unexpectedly gone (ok=%v torn=%v)", ok, torn)
	}

	if rc != 0 {
		t.Fatalf("refcount = %d after backstop + die, want 0 (never negative)", rc)
	}

	if _, tracked := r.mgr.PodClassOf(testPodUID); tracked {
		t.Fatal("pod state not cleared by die")
	}
}

// SandboxChanged after the backstop: the new sandbox must keep its own
// reference and link; the replaced sandbox's reference was already released.
func TestBackstop_SandboxChangedAfterNotJobKeepsNewSandboxRef(t *testing.T) {
	r := newBackstopManager(t, false, longGrace, time.Hour)

	fireBackstop(r.mgr)

	info := r.sandboxInfo
	info.SandboxID = "sandbox-replacement-0001"

	if !r.mgr.ObservePodSandbox(backstopMeta(), info, false) {
		t.Fatal("replacement sandbox refused")
	}

	if err := r.mgr.AttachPodSandbox(info); err != nil {
		t.Fatalf("AttachPodSandbox(replacement): %v", err)
	}

	rc, released, torn, ok := netnsState(r.mgr)
	if !ok || torn || released || rc != 1 {
		t.Fatalf("refcount=%d released=%v torn=%v ok=%v, want 1/false/false/true", rc, released, torn, ok)
	}

	r.mgr.mu.Lock()
	nctx := r.mgr.netnsContexts[testSharedNetnsIno]
	link, sandbox := nctx.podCgroupLink, nctx.sandboxID
	r.mgr.mu.Unlock()

	if link == nil || sandbox != info.SandboxID {
		t.Fatalf("new sandbox lost its link (link=%v sandbox=%q)", link, sandbox)
	}

	// The replaced sandbox dying afterwards must not touch the new one.
	r.mgr.DetachPodSandbox(testPodUID, testSandboxID)

	if rc, _, _, _ := netnsState(r.mgr); rc != 1 {
		t.Fatalf("refcount = %d after old sandbox die, want 1", rc)
	}
}

func TestBackstop_SandboxDieClearsState(t *testing.T) {
	r := newBackstopManager(t, false, longGrace, 0)

	if !r.mgr.PodTimerArmed(testPodUID) {
		t.Fatal("timer not armed for unknown pod")
	}

	gen := podGen(r.mgr)

	r.mgr.DetachPodSandbox(testPodUID, testSandboxID)

	if _, ok := r.mgr.PodClassOf(testPodUID); ok {
		t.Fatal("pod state not cleared on sandbox die")
	}

	r.mgr.podGraceExpired(testPodUID, gen) // stale callback: no state, no-op

	if r.mgr.PodBackstopStats().Detached != 0 {
		t.Fatal("stale callback acted after sandbox die")
	}
}

func TestBackstop_NotJobSetClearedOnDieAndBounded(t *testing.T) {
	r := newBackstopManager(t, false, longGrace, 0)

	fireBackstop(r.mgr)
	r.mgr.DetachPodSandbox(testPodUID, testSandboxID)

	if _, ok := r.mgr.PodClassOf(testPodUID); ok {
		t.Fatal("not-a-job mark survived sandbox die")
	}

	for i := 0; i < maxPodStates+50; i++ {
		r.mgr.ObservePodBuild(PodMeta{UID: "uid-" + strconv.Itoa(i)})
	}

	if n := len(r.mgr.pods); n > maxPodStates {
		t.Fatalf("pod table = %d entries, want <= %d", n, maxPodStates)
	}
}

func TestBackstop_GraceZeroDisables(t *testing.T) {
	r := newBackstopManager(t, false, 0, 0)

	if r.mgr.PodTimerArmed(testPodUID) {
		t.Fatal("timer armed with PodJobGrace = 0")
	}

	fireBackstop(r.mgr) // gen 0: must not act

	if r.mgr.PodBackstopStats().Detached != 0 || r.fp.ebpfClosed || !r.mgr.IsEnforced("sibling0000000000") {
		t.Fatal("backstop acted with PodJobGrace = 0")
	}
}

func TestBackstop_SiblingWithoutSandboxStartsTimer(t *testing.T) {
	fp := &fakePlatform{netnsByPID: map[int]uint64{300: testSharedNetnsIno}}
	mgr := NewManager(testLogger(), 32, []string{testUnroutableUpstream}, nil, fp, CredwatchConfig{}, ProcMemConfig{})
	mgr.NetnsGrace = 0
	mgr.PodJobGrace = longGrace

	t.Cleanup(func() { mgr.DetachAll() })

	skipped, err := mgr.PrepareSiblingNetns(backstopMeta(), "sibling0000000000", 300, "/sys/fs/cgroup/sib")
	if err != nil || skipped {
		t.Fatalf("PrepareSiblingNetns: skipped=%v err=%v", skipped, err)
	}

	if !mgr.PodTimerArmed(testPodUID) {
		t.Fatal("timer not armed for a sibling whose sandbox was never seen")
	}

	fireBackstop(mgr)

	if mgr.IsEnforced("sibling0000000000") || netnsCount(mgr) != 0 {
		t.Fatal("sibling of an unclassified pod was not detached")
	}
}

// A job-labelled sandbox recovered after its sibling upgrades the pod and
// cancels the timer the sibling started.
func TestBackstop_JobSandboxAfterSiblingUpgradesPod(t *testing.T) {
	sandboxCgroup, _, _ := makePodCgroupTree(t)
	fp := &fakePlatform{netnsByPID: map[int]uint64{300: testSharedNetnsIno, testSandboxPID: testSharedNetnsIno}}
	mgr := NewManager(testLogger(), 32, []string{testUnroutableUpstream}, nil, fp, CredwatchConfig{}, ProcMemConfig{})
	mgr.PodJobGrace = longGrace

	t.Cleanup(func() { mgr.DetachAll() })

	if _, err := mgr.PrepareSiblingNetns(backstopMeta(), "sibling0000000000", 300, "/sys/fs/cgroup/sib"); err != nil {
		t.Fatal(err)
	}

	if !mgr.PodTimerArmed(testPodUID) {
		t.Fatal("sibling should have armed the timer")
	}

	mgr.ObservePodSandbox(backstopMeta(), PodSandboxInfo{
		PodUID: testPodUID, SandboxID: testSandboxID, PID: testSandboxPID, CgroupPath: sandboxCgroup,
	}, true)

	if cls, _ := mgr.PodClassOf(testPodUID); cls != "job" || mgr.PodTimerArmed(testPodUID) {
		t.Fatalf("class = %q armed=%v, want job without timer", cls, mgr.PodTimerArmed(testPodUID))
	}
}

func TestBackstop_DetachAllCancelsTimers(t *testing.T) {
	r := newBackstopManager(t, false, longGrace, 0)
	gen := podGen(r.mgr)

	r.mgr.DetachAll()

	if r.mgr.PodTimerArmed(testPodUID) {
		t.Fatal("timer still armed after DetachAll")
	}

	r.mgr.podGraceExpired(testPodUID, gen) // late callback after shutdown

	if got := r.mgr.PodBackstopStats().Detached; got != 0 {
		t.Fatalf("backstop acted after DetachAll (Detached=%d)", got)
	}
}

func TestBackstop_EmptyPodUIDIsPlainPrepareNetns(t *testing.T) {
	fp := &fakePlatform{netnsByPID: map[int]uint64{300: testSharedNetnsIno}}
	mgr := NewManager(testLogger(), 32, []string{testUnroutableUpstream}, nil, fp, CredwatchConfig{}, ProcMemConfig{})
	mgr.PodJobGrace = longGrace

	t.Cleanup(func() { mgr.DetachAll() })

	skipped, err := mgr.PrepareSiblingNetns(PodMeta{}, "sibling0000000000", 300, "/sys/fs/cgroup/sib")
	if err != nil || skipped {
		t.Fatalf("skipped=%v err=%v", skipped, err)
	}

	if len(mgr.pods) != 0 {
		t.Fatal("empty pod UID must not create pod state")
	}
}

// The backstop fires while a sibling's PrepareNetns is in flight: the late
// sibling must be undone, not left attached to a pod marked not-a-job.
func TestBackstop_FiresWhileSiblingMidAttach(t *testing.T) {
	r := newBackstopManager(t, false, longGrace, 0)
	r.gate.armed.Store(true)

	var (
		wg      sync.WaitGroup
		skipped bool
		err     error
	)

	wg.Add(1)

	go func() {
		defer wg.Done()

		skipped, err = r.mgr.PrepareSiblingNetns(backstopMeta(), "sibling2222222222", 301, "/sys/fs/cgroup/sib3")
	}()

	select {
	case <-r.gate.entered:
	case <-time.After(3 * time.Second):
		t.Fatal("sibling attach never reached the gate")
	}

	fireBackstop(r.mgr)
	close(r.gate.release)
	wg.Wait()

	if err != nil || skipped {
		t.Fatalf("PrepareSiblingNetns: skipped=%v err=%v", skipped, err)
	}

	if r.mgr.IsEnforced("sibling2222222222") || r.mgr.IsEnforced("sibling0000000000") {
		t.Fatal("a sibling is still enforced after the backstop")
	}

	if netnsCount(r.mgr) != 0 {
		t.Fatalf("netns contexts = %d, want 0 after the undo", netnsCount(r.mgr))
	}
}

// The timer callback racing a build container's ObservePodBuild: whichever
// order wins, the pod must end up monitorable (not left as not_job) and the
// build must attach.
func TestBackstop_CallbackRacesObservePodBuild(t *testing.T) {
	for i := 0; i < 20; i++ {
		r := newBackstopManager(t, false, longGrace, 0)
		gen := podGen(r.mgr)

		var wg sync.WaitGroup

		wg.Add(2)

		go func() { defer wg.Done(); r.mgr.podGraceExpired(testPodUID, gen) }()
		go func() { defer wg.Done(); r.mgr.ObservePodBuild(backstopMeta()) }()

		wg.Wait()

		if cls, _ := r.mgr.PodClassOf(testPodUID); cls == "not_job" {
			t.Fatalf("iteration %d: pod left not_job after a build container was observed", i)
		}

		e, err := r.mgr.Attach(context.Background(),
			ContainerInfo{ContainerID: testBuildID, ProjectPath: "team/app"}, testBuildPID, testPolicy("audit"))
		if err != nil || e == nil {
			t.Fatalf("iteration %d: build Attach: e=%v err=%v", i, e, err)
		}

		r.mgr.DetachAll()
	}
}

// injectBuildAt runs ObservePodBuild from a goroutine when the callback
// reaches stage, and holds the callback there until the build has set
// sawBuild (so it deterministically lands between the mark and the release).
func injectBuildAt(r *backstopRig, stage string, done *sync.WaitGroup) {
	var once sync.Once

	r.mgr.podBackstopHook = func(s string) {
		if s != stage {
			return
		}

		once.Do(func() {
			done.Add(1)

			go func() {
				defer done.Done()
				r.mgr.ObservePodBuild(backstopMeta())
			}()

			deadline := time.Now().Add(3 * time.Second)
			for time.Now().Before(deadline) {
				r.mgr.podMu.Lock()
				saw := r.mgr.pods[testPodUID].sawBuild
				r.mgr.podMu.Unlock()

				if saw {
					return
				}

				time.Sleep(time.Millisecond)
			}
		})
	}
}

// A build container observed right after the callback marked the pod
// not_job: the callback aborts before detaching anything, the pod stays
// attached, the build attaches, and no reference is dropped.
func TestBackstop_BuildBetweenMarkAndDetachAborts(t *testing.T) {
	r := newBackstopManager(t, false, longGrace, time.Hour)

	var wg sync.WaitGroup

	injectBuildAt(r, "marked", &wg)
	fireBackstop(r.mgr)
	wg.Wait()

	if r.mgr.PodBackstopStats().Detached != 0 || !r.mgr.IsEnforced("sibling0000000000") {
		t.Fatal("callback detached a pod that had a build container")
	}

	rc, released, _, ok := netnsState(r.mgr)
	if !ok || released || rc != 2 { // sandbox + sibling
		t.Fatalf("refcount=%d released=%v ok=%v, want 2/false/true", rc, released, ok)
	}

	if cls, _ := r.mgr.PodClassOf(testPodUID); cls != "unknown" {
		t.Fatalf("class = %q, want unknown", cls)
	}

	e, err := r.mgr.Attach(context.Background(),
		ContainerInfo{ContainerID: testBuildID, ProjectPath: "team/app"}, testBuildPID, testPolicy("audit"))
	if err != nil || e == nil {
		t.Fatalf("build Attach: e=%v err=%v", e, err)
	}
}

// The build slips in after the callback's last check, just before it
// releases the sandbox reference: the release happens, ObservePodBuild waits
// for the callback and then retakes the reference. The pod ends with a live
// link and a non-negative refcount.
func TestBackstop_BuildBetweenCheckAndReleaseRetakesRef(t *testing.T) {
	r := newBackstopManager(t, false, longGrace, time.Hour)

	var wg sync.WaitGroup

	injectBuildAt(r, "pre_release", &wg)
	fireBackstop(r.mgr)
	wg.Wait()

	rc, released, torn, ok := netnsState(r.mgr)
	if !ok || torn || released || rc != 1 {
		t.Fatalf("refcount=%d released=%v torn=%v ok=%v, want 1/false/false/true (sandbox ref retaken)", rc, released, torn, ok)
	}

	r.mgr.mu.Lock()
	link := r.mgr.netnsContexts[testSharedNetnsIno].podCgroupLink
	r.mgr.mu.Unlock()

	if link == nil {
		t.Fatal("pod link lost")
	}

	e, err := r.mgr.Attach(context.Background(),
		ContainerInfo{ContainerID: testBuildID, ProjectPath: "team/app"}, testBuildPID, testPolicy("audit"))
	if err != nil || e == nil {
		t.Fatalf("build Attach: e=%v err=%v", e, err)
	}

	r.mgr.DetachPodSandbox(testPodUID, testSandboxID)

	if rc, _, _, _ := netnsState(r.mgr); rc != 1 { // the build's ref remains
		t.Fatalf("refcount after die = %d, want 1", rc)
	}
}

// --- strict mode (RequireJobLabels) ---

func newStrictManager(t *testing.T) (*Manager, *fakePlatform, PodSandboxInfo) {
	t.Helper()

	sandboxCgroup, _, _ := makePodCgroupTree(t)
	fp := &fakePlatform{netnsByPID: map[int]uint64{
		testSandboxPID: testSharedNetnsIno, testBuildPID: testSharedNetnsIno, 300: testSharedNetnsIno,
	}}
	mgr := NewManager(testLogger(), 32, []string{testUnroutableUpstream}, nil, fp, CredwatchConfig{}, ProcMemConfig{})
	mgr.NetnsGrace = 0
	mgr.PodJobGrace = longGrace
	mgr.RequireJobLabels = true

	t.Cleanup(func() { mgr.DetachAll() })

	return mgr, fp, PodSandboxInfo{
		PodUID: testPodUID, SandboxID: testSandboxID, PID: testSandboxPID, CgroupPath: sandboxCgroup,
	}
}

func TestRequireJobLabels_LabelledPodAttached(t *testing.T) {
	mgr, _, info := newStrictManager(t)

	if !mgr.ObservePodSandbox(backstopMeta(), info, true) {
		t.Fatal("job-labelled sandbox refused in strict mode")
	}

	if cls, _ := mgr.PodClassOf(testPodUID); cls != "job" {
		t.Fatalf("class = %q, want job", cls)
	}
}

func TestRequireJobLabels_UnlabelledPodIgnored(t *testing.T) {
	mgr, _, info := newStrictManager(t)

	if mgr.ObservePodSandbox(backstopMeta(), info, false) {
		t.Fatal("unlabelled sandbox must not be attached in strict mode")
	}

	if cls, _ := mgr.PodClassOf(testPodUID); cls != "ignored" || mgr.PodTimerArmed(testPodUID) {
		t.Fatalf("class = %q armed=%v, want ignored without timer", cls, mgr.PodTimerArmed(testPodUID))
	}

	// Re-observing does not double count.
	mgr.ObservePodSandbox(backstopMeta(), info, false)

	if st := mgr.PodBackstopStats(); st.PodsIgnored != 1 || st.IgnoredPods != 1 {
		t.Fatalf("stats = %+v, want 1 ignored", st)
	}

	if netnsCount(mgr) != 0 {
		t.Fatal("ignored pod created a netns context")
	}
}

func TestRequireJobLabels_SiblingOfIgnoredPodSkipped(t *testing.T) {
	mgr, _, info := newStrictManager(t)
	mgr.ObservePodSandbox(backstopMeta(), info, false)

	skipped, err := mgr.PrepareSiblingNetns(backstopMeta(), "sibling0000000000", 300, "/sys/fs/cgroup/sib")
	if err != nil || !skipped || netnsCount(mgr) != 0 {
		t.Fatalf("skipped=%v err=%v contexts=%d, want skipped", skipped, err, netnsCount(mgr))
	}
}

func TestRequireJobLabels_BuildInIgnoredPodStillAttaches(t *testing.T) {
	mgr, _, info := newStrictManager(t)
	mgr.ObservePodSandbox(backstopMeta(), info, false)

	mgr.ObservePodBuild(backstopMeta())

	if cls, _ := mgr.PodClassOf(testPodUID); cls != "unknown" {
		t.Fatalf("class = %q, want unknown after a build container", cls)
	}

	e, err := mgr.Attach(context.Background(),
		ContainerInfo{ContainerID: testBuildID, ProjectPath: "team/app"}, testBuildPID, testPolicy("audit"))
	if err != nil || e == nil || !mgr.IsEnforced(testBuildID) {
		t.Fatalf("build container in ignored pod not attached: e=%v err=%v", e, err)
	}

	if mgr.PodTimerArmed(testPodUID) {
		t.Fatal("timer armed for a pod with a build container")
	}
}

func TestRequireJobLabels_DieClearsIgnoredMark(t *testing.T) {
	mgr, _, info := newStrictManager(t)
	mgr.ObservePodSandbox(backstopMeta(), info, false)

	mgr.DetachPodSandbox(testPodUID, testSandboxID)

	if _, ok := mgr.PodClassOf(testPodUID); ok {
		t.Fatal("ignored mark survived sandbox die")
	}
}

func TestRequireJobLabels_SiblingWithoutSandboxAttachedProvisionally(t *testing.T) {
	mgr, _, _ := newStrictManager(t)

	skipped, err := mgr.PrepareSiblingNetns(backstopMeta(), "sibling0000000000", 300, "/sys/fs/cgroup/sib")
	if err != nil || skipped || !mgr.PodTimerArmed(testPodUID) {
		t.Fatalf("skipped=%v err=%v armed=%v, want attached with backstop", skipped, err, mgr.PodTimerArmed(testPodUID))
	}
}

func TestRequireJobLabels_FlagOffUnchanged(t *testing.T) {
	mgr, _, info := newStrictManager(t)
	mgr.RequireJobLabels = false

	if !mgr.ObservePodSandbox(backstopMeta(), info, false) {
		t.Fatal("unlabelled sandbox refused with strict mode off")
	}

	if cls, _ := mgr.PodClassOf(testPodUID); cls != "unknown" || !mgr.PodTimerArmed(testPodUID) {
		t.Fatalf("class = %q armed=%v, want unknown with timer", cls, mgr.PodTimerArmed(testPodUID))
	}
}

func TestRequireJobLabels_DockerPathUnaffected(t *testing.T) {
	mgr, _, _ := newStrictManager(t)

	if !mgr.ObservePodSandbox(PodMeta{}, PodSandboxInfo{SandboxID: "x"}, false) {
		t.Fatal("empty pod UID must be unaffected by strict mode")
	}

	skipped, err := mgr.PrepareSiblingNetns(PodMeta{}, "sibling0000000000", 300, "/sys/fs/cgroup/sib")
	if err != nil || skipped || len(mgr.pods) != 0 {
		t.Fatalf("skipped=%v err=%v pods=%d", skipped, err, len(mgr.pods))
	}
}

// A replaced, unlabelled sandbox of a pod that already ran a build container
// is not ignored in strict mode: a real job must keep its pod-level attach.
func TestRequireJobLabels_ReplacedSandboxAfterBuildNotIgnored(t *testing.T) {
	mgr, _, info := newStrictManager(t)

	mgr.ObservePodBuild(backstopMeta())

	info.SandboxID = "sandbox-replacement-0002"

	if !mgr.ObservePodSandbox(backstopMeta(), info, false) {
		t.Fatal("unlabelled sandbox of a pod with a build container was ignored")
	}

	if cls, _ := mgr.PodClassOf(testPodUID); cls == "ignored" {
		t.Fatal("pod with a build container marked ignored")
	}
}
