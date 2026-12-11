package enforcer

import (
	"time"
)

// Pod classification and the "never became a job" backstop.
//
// The agent attaches to every pod in the configured runner namespace. A pod
// that is not a CI job (for example the runner manager, a long-lived pod that
// shares the namespace) never produces a build container, so its sibling
// attach ("audit-all until the build container joins") would otherwise stay
// in place for the lifetime of the pod and cost a DNS proxy, nftables
// redirect and eBPF objects per node.
//
// Pods are classified when their sandbox is seen:
//
//   - job: the sandbox carries the job labels the runner's Kubernetes
//     executor sets. Attached as always, no timeout.
//   - unknown: no such labels (manager pod, a runner that predates the
//     labels, sibling whose sandbox was never seen). Attached as always,
//     provisionally. If no build container (non-empty ProjectPath) joins
//     within PodJobGrace, everything attached for the pod is detached and
//     the pod is remembered as "not a job" so later sibling events are
//     skipped.
//
// The backstop only ever detaches. A build container that shows up later
// (slow image pull on an old runner) is attached through the normal Attach
// path regardless, and clears the "not a job" mark.
//
// Lock order: podMu is a leaf lock. It is never held while taking m.mu or
// nctx.mu, and m.mu is never held while taking podMu. Teardown
// (Detach / detachPodSandbox) always runs with podMu released, so it reuses
// the existing refcount and deferredTeardown handling unchanged.

// maxPodStates bounds the per-pod classification table in case die events
// are missed. The oldest entry is evicted first; an evicted pod simply loses
// its remembered class (an evicted unknown pod stays attached, fail-open to
// the old behaviour).
const maxPodStates = 4096

type podClass int

const (
	podUnknown podClass = iota
	podJob
	podNotJob
	// podIgnored: strict mode (RequireJobLabels) and the sandbox lacks the
	// job labels; the pod is never attached.
	podIgnored
)

func (c podClass) String() string {
	switch c {
	case podJob:
		return "job"
	case podNotJob:
		return "not_job"
	case podIgnored:
		return "ignored"
	default:
		return "unknown"
	}
}

// PodMeta identifies a Kubernetes pod for classification and logging.
type PodMeta struct {
	UID       string // io.kubernetes.pod.uid; empty (Docker/Podman) disables all pod logic
	Name      string
	Namespace string
}

type podState struct {
	class     podClass
	meta      PodMeta
	sandboxID string
	// sandbox is the latest sandbox seen for the pod, kept so the pod-level
	// attach can be redone if a build container turns up after the backstop
	// detached the pod.
	sandbox  PodSandboxInfo
	siblings map[string]struct{}
	sawBuild bool
	timer    *time.Timer
	gen      uint64 // identifies the armed timer; stale callbacks compare it
	seq      uint64 // creation order, for eviction
	// inflight is non-nil while a backstop callback is detaching this pod;
	// closed when it finishes. ObservePodBuild waits on it before it
	// re-attaches, so the callback can never drop a reference the
	// re-attach just took.
	inflight chan struct{}
}

// PodBackstopStats is a point-in-time snapshot for metrics.
type PodBackstopStats struct {
	Detached      uint64 // pods detached by the backstop since start
	JobPods       int
	UnknownPods   int
	NotJobPods    int
	IgnoredPods   int    // pods currently marked ignored (strict mode)
	PodsIgnored   uint64 // pods ignored in strict mode since start
	NetnsContexts int    // currently attached netns contexts
}

// PodBackstopStats returns the current backstop counters and gauges.
func (m *Manager) PodBackstopStats() PodBackstopStats {
	s := PodBackstopStats{Detached: m.podDetached.Load(), PodsIgnored: m.podIgnored.Load()}

	m.podMu.Lock()
	for _, st := range m.pods {
		switch st.class {
		case podJob:
			s.JobPods++
		case podNotJob:
			s.NotJobPods++
		case podIgnored:
			s.IgnoredPods++
		default:
			s.UnknownPods++
		}
	}
	m.podMu.Unlock()

	m.mu.Lock()
	s.NetnsContexts = len(m.netnsContexts)
	m.mu.Unlock()

	return s
}

// PodClassOf is a diagnostic, read-only accessor (tests, debugging); never
// gate behaviour on it. It returns the remembered class of a pod ("job", "unknown",
// "not_job", "ignored") and whether the pod is tracked at all.
func (m *Manager) PodClassOf(podUID string) (string, bool) {
	m.podMu.Lock()
	defer m.podMu.Unlock()

	st := m.pods[podUID]
	if st == nil {
		return "", false
	}

	return st.class.String(), true
}

// newPodStateLocked creates and registers a state, evicting the oldest one
// beyond maxPodStates. Caller holds podMu.
func (m *Manager) newPodStateLocked(meta PodMeta) *podState {
	if m.pods == nil {
		m.pods = make(map[string]*podState)
	}

	// Eviction consequences (only reachable when die events were missed):
	// an evicted not_job pod loses its mark, so if it restarts its sandbox
	// is attached again and gets one more grace period before the backstop
	// re-detaches it; an evicted job pod is re-created as "unknown" by its
	// next sibling event, but its pod-level link (attached from the job
	// sandbox) keeps covering it, and a build container (ProjectPath)
	// cancels the new timer. Evicting the oldest keeps live pods, which are
	// the newest, intact.
	if len(m.pods) >= maxPodStates {
		var (
			oldestUID string
			oldest    *podState
		)

		for uid, st := range m.pods {
			if oldest == nil || st.seq < oldest.seq {
				oldestUID, oldest = uid, st
			}
		}

		if oldest != nil {
			m.stopPodTimerLocked(oldest)
			delete(m.pods, oldestUID)
		}
	}

	m.podSeq++
	st := &podState{meta: meta, seq: m.podSeq, siblings: make(map[string]struct{})}
	m.pods[meta.UID] = st

	return st
}

func (m *Manager) stopPodTimerLocked(st *podState) {
	if st.timer != nil {
		st.timer.Stop()
		st.timer = nil
	}

	st.gen = 0
}

// armPodTimerLocked starts the grace timer for an unknown pod. No-op when
// the backstop is disabled, the manager is shutting down, a timer is already
// armed, or a build container has been seen. Caller holds podMu.
func (m *Manager) armPodTimerLocked(st *podState) {
	if m.PodJobGrace <= 0 || m.podsClosed || st.timer != nil || st.sawBuild || st.class != podUnknown {
		return
	}

	m.podGen++
	gen := m.podGen
	uid := st.meta.UID
	st.gen = gen
	st.timer = time.AfterFunc(m.PodJobGrace, func() { m.podGraceExpired(uid, gen) })
}

func mergeMeta(st *podState, meta PodMeta) {
	if meta.Name != "" {
		st.meta.Name = meta.Name
	}

	if meta.Namespace != "" {
		st.meta.Namespace = meta.Namespace
	}
}

// ObservePodSandbox classifies a pod from its sandbox (pause container).
// jobLabelled reports whether the sandbox carries the runner's job labels.
// Call it before AttachPodSandbox, passing the same info. It returns false
// when the sandbox must not be attached: it duplicates one the backstop
// already detached, or (RequireJobLabels) the sandbox has no job labels.
func (m *Manager) ObservePodSandbox(meta PodMeta, info PodSandboxInfo, jobLabelled bool) bool {
	sandboxID := info.SandboxID

	if meta.UID == "" {
		return true
	}

	m.podMu.Lock()

	st := m.pods[meta.UID]
	if st == nil {
		st = m.newPodStateLocked(meta)
	} else if st.class == podNotJob {
		if !jobLabelled && st.sandboxID == sandboxID {
			m.podMu.Unlock()

			return false
		}
		// A different sandbox (or a job-labelled one) for a pod judged "not
		// a job": start over, monitoring resumes.
		st.class = podUnknown
		st.sawBuild = false
	}

	mergeMeta(st, meta)
	st.sandboxID = sandboxID
	st.sandbox = info

	if m.RequireJobLabels && !jobLabelled && st.class != podJob && !st.sawBuild {
		return m.ignorePodLocked(st, meta)
	}

	switch {
	case jobLabelled:
		st.class = podJob
		m.stopPodTimerLocked(st)
	case st.class == podUnknown:
		m.armPodTimerLocked(st)
	case st.class == podIgnored:
		st.class = podUnknown // a later sandbox for this pod, strict mode off or labelled
		m.armPodTimerLocked(st)
	}

	class, grace := st.class, m.PodJobGrace
	m.podMu.Unlock()

	m.logger.Info("pod classified",
		"pod_uid", meta.UID,
		"pod_name", meta.Name,
		"namespace", meta.Namespace,
		"class", class.String(),
		"job_grace", grace,
	)

	return true
}

// ignorePodLocked marks the pod ignored (strict mode) and releases podMu.
// It logs and counts once per pod. Siblings attached provisionally before
// the sandbox was seen are detached. Always returns false (do not attach).
func (m *Manager) ignorePodLocked(st *podState, meta PodMeta) bool {
	first := st.class != podIgnored
	st.class = podIgnored
	m.stopPodTimerLocked(st)

	siblings := make([]string, 0, len(st.siblings))
	for id := range st.siblings {
		siblings = append(siblings, id)
	}

	st.siblings = make(map[string]struct{})
	m.podMu.Unlock()

	if first {
		m.podIgnored.Add(1)
		m.logger.Info("pod ignored: not attached",
			"pod_uid", meta.UID,
			"pod_name", meta.Name,
			"namespace", meta.Namespace,
			"reason", "no job labels",
		)
	}

	for _, id := range siblings {
		m.Detach(id)
	}

	return false
}

// ObservePodBuild records that a build container (non-empty ProjectPath)
// belongs to the pod. It cancels the grace timer and clears a "not a job" or
// "ignored" mark, and, when the pod had been detached or never attached,
// redoes the pod-level attach. Call it before Attach; it never prevents the
// attach.
//
// If a backstop callback is mid-detach, sawBuild (set first, under podMu)
// makes it abort at its next check, and this call waits (bounded) for it to
// finish before re-attaching. The callback never waits on anything this
// call holds, so there is no deadlock; the wait guarantees the callback
// cannot drop a reference the re-attach takes.
func (m *Manager) ObservePodBuild(meta PodMeta) {
	if meta.UID == "" {
		return
	}

	m.podMu.Lock()

	st := m.pods[meta.UID]
	if st == nil {
		st = m.newPodStateLocked(meta)
	}

	mergeMeta(st, meta)

	prev := st.class
	if prev == podNotJob || prev == podIgnored {
		st.class = podUnknown
	}

	st.sawBuild = true
	m.stopPodTimerLocked(st)
	sandbox := st.sandbox
	inflight := st.inflight
	m.podMu.Unlock()

	if inflight != nil {
		select {
		case <-inflight:
		case <-time.After(podInflightWait):
			m.logger.Warn("pod backstop still detaching; re-attaching anyway", "pod_uid", meta.UID)
		}
	}

	switch prev {
	case podNotJob:
		m.logger.Info("build container joined a pod previously marked not a job; monitoring resumed",
			"pod_uid", meta.UID, "pod_name", meta.Name, "namespace", meta.Namespace)
	case podIgnored:
		m.logger.Warn("build container in a pod without job labels; attaching anyway",
			"pod_uid", meta.UID, "pod_name", meta.Name, "namespace", meta.Namespace)
	default:
		if inflight == nil {
			return
		}
	}

	m.reattachPodSandbox(meta, sandbox)
}

// podInflightWait bounds how long ObservePodBuild waits for an in-flight
// backstop callback.
const podInflightWait = 30 * time.Second

// reattachPodSandbox redoes the pod-level attach for a pod the backstop had
// detached, so a late build container gets the same pod-cgroup coverage
// (no per-container first-packet window) as in a normal job pod. Best
// effort: it never blocks or fails the build container's own attach.
func (m *Manager) reattachPodSandbox(meta PodMeta, sandbox PodSandboxInfo) {
	if sandbox.SandboxID == "" || sandbox.PID <= 0 {
		return
	}

	// The sandbox must still be alive; its netns inode lookup fails once
	// the pause process is gone.
	ino, err := m.platform.NetnsInode(sandbox.PID)
	if err != nil || ino == 0 {
		m.logger.Debug("pod sandbox gone; not re-attaching pod-level filter",
			"pod_uid", meta.UID)

		return
	}

	err = m.AttachPodSandbox(sandbox)
	if err != nil {
		m.logger.Warn("re-attach pod sandbox for late build container failed; per-container attach will be used",
			"pod_uid", meta.UID, "pod_name", meta.Name, "error", err)
	}
}

// PodTimerArmed reports whether a grace timer is pending for the pod.
// Diagnostic, read-only: for tests and debugging; never gate behaviour on it.
func (m *Manager) PodTimerArmed(podUID string) bool {
	m.podMu.Lock()
	defer m.podMu.Unlock()

	st := m.pods[podUID]

	return st != nil && st.timer != nil
}

func (m *Manager) podsAreClosed() bool {
	m.podMu.Lock()
	defer m.podMu.Unlock()

	return m.podsClosed
}

// PrepareSiblingNetns is PrepareNetns for a K8s sibling container, with the
// pod backstop applied: a pod already marked "not a job" is skipped
// (skipped == true, no error). A pod whose sandbox was never seen starts
// its grace timer here. With an empty pod UID (Docker/Podman) it is exactly
// PrepareNetns.
func (m *Manager) PrepareSiblingNetns(meta PodMeta, containerID string, pid int, cgroupPath string) (bool, error) {
	if meta.UID == "" {
		return false, m.PrepareNetns(containerID, pid, cgroupPath)
	}

	m.podMu.Lock()

	st := m.pods[meta.UID]
	if st == nil {
		st = m.newPodStateLocked(meta)
		m.armPodTimerLocked(st)

		if m.RequireJobLabels {
			m.logger.Debug("sibling of a pod whose sandbox was not seen; cannot classify, attaching provisionally",
				"pod_uid", meta.UID)
		}
	}

	if st.class == podNotJob || st.class == podIgnored {
		m.podMu.Unlock()
		m.logger.Debug("sibling of a pod not attached as a job; skipped",
			"container_id", truncID(containerID), "pod_uid", meta.UID)

		return true, nil
	}

	mergeMeta(st, meta)
	m.podMu.Unlock()

	err := m.PrepareNetns(containerID, pid, cgroupPath)
	if err != nil {
		return false, err
	}

	m.podMu.Lock()
	st = m.pods[meta.UID]

	switch {
	case st == nil || st.class == podJob:
		// Job pods and untracked pods need no sibling bookkeeping.
		m.podMu.Unlock()
	case st.class == podNotJob:
		// The backstop fired while this attach was in flight; undo it.
		m.podMu.Unlock()
		m.Detach(containerID)
	default:
		st.siblings[containerID] = struct{}{}
		m.podMu.Unlock()
	}

	return false, nil
}

// releasePod forgets a pod's state on sandbox die. A die for a sandbox that
// was replaced (SandboxChanged) leaves the new sandbox's state alone.
func (m *Manager) releasePod(podUID, sandboxID string) {
	if podUID == "" {
		return
	}

	m.podMu.Lock()
	defer m.podMu.Unlock()

	st := m.pods[podUID]
	if st == nil {
		return
	}

	if st.sandboxID != "" && sandboxID != "" && st.sandboxID != sandboxID {
		return
	}

	m.stopPodTimerLocked(st)
	delete(m.pods, podUID)
}

// stopPodTimers cancels every armed grace timer and refuses new ones.
// Called from DetachAll.
func (m *Manager) stopPodTimers() {
	m.podMu.Lock()
	m.podsClosed = true

	for _, st := range m.pods {
		m.stopPodTimerLocked(st)
	}
	m.podMu.Unlock()

	// Wait for a callback that already passed its checks. It re-checks
	// podsClosed before each detach, so this returns promptly.
	m.podWG.Wait()
}

// podGraceExpired is the timer callback: the pod never produced a build
// container within PodJobGrace.
func (m *Manager) podGraceExpired(uid string, gen uint64) {
	m.podMu.Lock()

	st := m.pods[uid]
	if st == nil || gen == 0 || st.gen != gen || st.class != podUnknown || st.sawBuild || m.podsClosed {
		m.podMu.Unlock()

		return
	}

	m.podWG.Add(1) // under podMu, before podsClosed can be set: stopPodTimers waits for us
	defer m.podWG.Done()

	st.class = podNotJob
	st.timer = nil
	st.gen = 0

	done := make(chan struct{})
	st.inflight = done

	defer func() {
		m.podMu.Lock()
		if st.inflight == done {
			st.inflight = nil
		}
		m.podMu.Unlock()
		close(done)
	}()

	siblings := make([]string, 0, len(st.siblings))
	for id := range st.siblings {
		siblings = append(siblings, id)
	}

	st.siblings = make(map[string]struct{})
	sandboxID := st.sandboxID
	meta := st.meta
	m.podMu.Unlock()

	m.podHook("marked")

	m.logger.Info("pod never became a CI job within the grace period; detaching",
		"pod_uid", meta.UID,
		"pod_name", meta.Name,
		"namespace", meta.Namespace,
		"job_grace", m.PodJobGrace,
		"siblings", len(siblings),
	)

	// Siblings first, then the sandbox link: the pod link holds a netns
	// reference, so the context is torn down (via the usual refcount and
	// NetnsGrace handling) only once everything is released. A build
	// container that shows up sets sawBuild; every step re-checks it under
	// podMu and aborts, leaving the pod attached.
	for _, id := range siblings {
		if m.backstopAborted(st) {
			return
		}

		m.Detach(id)
	}

	if sandboxID != "" {
		if m.backstopAborted(st) {
			return
		}

		m.podHook("pre_release")
		m.releasePodSandboxRef(uid, sandboxID)
	}

	m.podDetached.Add(1)
}

// backstopAborted reports whether an in-flight backstop must stop: the
// manager is shutting down, the pod state was replaced, or a build container
// has been observed.
func (m *Manager) backstopAborted(st *podState) bool {
	m.podMu.Lock()
	defer m.podMu.Unlock()

	return m.podsClosed || st.sawBuild || m.pods[st.meta.UID] != st
}

// podHook is a test seam between backstop steps; nil in production.
func (m *Manager) podHook(stage string) {
	if m.podBackstopHook != nil {
		m.podBackstopHook(stage)
	}
}
