package enforcer

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"syscall"
	"time"

	"gitlab.com/leitwacht/leitwacht-agent/agentcore/policy"
)

// PodSandboxInfo describes the K8s pause container that anchors a pod's
// netns + cgroup hierarchy.
type PodSandboxInfo struct {
	PodUID     string // io.kubernetes.pod.uid
	SandboxID  string // sandbox container ID
	PID        int    // sandbox process PID (for netns inode lookup)
	CgroupPath string // sandbox container's absolute cgroup path
}

// AttachPodSandbox sets up pod-level eBPF cgroup_skb attach on the K8s
// pause container's task-start. Derives the parent pod cgroup from the
// sandbox's cgroup, attaches the eBPF egress filter there once for the
// whole pod, and primes netns-level DNS infrastructure with an audit-all
// policy. When real containers (init / helper / build) later call Attach,
// they take the joiner branch, swap the policy in place, and skip the
// per-container AttachCgroup call.
//
// Returns nil with a warn-log for the per-container fallback when the
// cgroup path doesn't match a recognised K8s shape (Docker, Podman, plain
// containerd) or when the derived pod cgroup directory isn't on disk
// (pod being torn down concurrently).
func (m *Manager) AttachPodSandbox(info PodSandboxInfo) error {
	start := time.Now()

	podCgroup, err := PodCgroupFromContainer(info.CgroupPath)
	if err != nil {
		m.logger.Warn("pod-cgroup derivation failed at sandbox start; per-container fallback will engage on real-container attach",
			"err", err,
			"sandbox_cgroup", info.CgroupPath,
			"pod_uid", info.PodUID,
		)

		return nil
	}

	// Belt-and-braces: explicit stat for diagnostic clarity. AttachCgroup
	// would surface ENOENT itself, but the explicit warn here makes the
	// concurrent-teardown case obvious in logs.
	_, statErr := os.Stat(podCgroup)
	if statErr != nil {
		m.logger.Warn("pod cgroup directory missing at sandbox start; per-container fallback will engage",
			"pod_cgroup", podCgroup,
			"err", statErr,
			"pod_uid", info.PodUID,
		)

		return nil
	}

	netnsIno, netnsErr := m.platform.NetnsInode(info.PID)
	if netnsErr != nil {
		return fmt.Errorf("sandbox netns inode lookup: %w", netnsErr)
	}

	if netnsIno == 0 {
		return fmt.Errorf("sandbox pid %d: %w", info.PID, ErrNetnsInodeZero)
	}

	// A grace-timer teardown can win the race between finding the context
	// and linking it; the context is then gone from the map, so retry once
	// against a fresh one.
	var attachErr error

	for range 2 {
		attachErr = m.attachPodSandboxOnce(netnsIno, podCgroup, info, start)
		if !errors.Is(attachErr, errNetnsGone) {
			return attachErr
		}
	}

	return attachErr
}

func (m *Manager) attachPodSandboxOnce(netnsIno uint64, podCgroup string, info PodSandboxInfo, start time.Time) error {
	// SandboxChanged + duplicate-ignore are caller-specific early returns:
	// they need the existing-nctx state read under m.mu before deciding,
	// which doesn't fit acquireOrCreateNetnsContext's "lookup-or-create"
	// shape. Handle them inline, then fall through to the helper.
	if handled, sandboxErr := m.handleExistingPodSandbox(netnsIno, podCgroup, info); handled {
		return sandboxErr
	}

	auditPol := &policy.ResolvedPolicy{
		Action:   policy.ActionAudit,
		Enrolled: true,
		RuleSets: map[string][]policy.Rule{"": nil},
	}

	nctx, _, err := m.acquireOrCreateNetnsContext(netnsIno, func(n *NetnsContext) error {
		return m.initNetnsContext(n, info.PID, auditPol)
	})
	if err != nil {
		return fmt.Errorf("init netns for pod sandbox: %w", err)
	}

	attachErr := m.attachPodLink(nctx, podCgroup, info)
	if attachErr != nil {
		// Only a fresh-creator context should be torn down on attach
		// failure; a promoted-existing nctx still has real containers
		// or other refcounts keeping it alive. acquireOrCreateNetnsContext
		// returns the same nctx for both, so consult refcount instead
		// of the created flag. teardownNetnsContext is idempotent and
		// only unmaps nctx itself, so a pending grace timer or a recycled
		// inode's newer context is unaffected.
		m.mu.Lock()
		shouldTeardown := nctx.refcount == 0
		m.mu.Unlock()

		if shouldTeardown {
			m.teardownNetnsContext(nctx)
		}

		return attachErr
	}

	m.logger.Info("pod sandbox attached at pod cgroup",
		"pod_uid", info.PodUID,
		"sandbox_id", truncID(info.SandboxID),
		"pod_cgroup", podCgroup,
		"netns_inode", netnsIno,
		"duration_ms", time.Since(start).Milliseconds(),
	)

	return nil
}

// handleExistingPodSandbox inspects the existing NetnsContext (if any)
// for netnsIno and returns (true, …) if the call was fully handled here:
//
//   - duplicate sandbox-start: ignored, returns (true, nil)
//   - SandboxChanged: tears down the old pod-cgroup state and re-attaches,
//     returns (true, attachErr)
//
// Returns (false, nil) when the caller should fall through to the
// create-or-promote path via acquireOrCreateNetnsContext.
func (m *Manager) handleExistingPodSandbox(netnsIno uint64, podCgroup string, info PodSandboxInfo) (bool, error) {
	m.mu.Lock()

	nctx := m.netnsContexts[netnsIno]
	if nctx == nil {
		m.mu.Unlock()

		return false, nil
	}

	if !nctx.podAttached {
		// Real container raced ahead of the sandbox event; fall through
		// so the helper waits on its <-ready and we then promote it.
		m.mu.Unlock()

		return false, nil
	}

	released := nctx.podRefReleased

	if nctx.sandboxID == info.SandboxID {
		if released && nctx.podRefBackstop {
			// The backstop released the sandbox's reference but kept the
			// link (late build container, same sandbox): take the
			// reference back so the sandbox's die releases it normally.
			// A reference released by the sandbox's own die is not
			// re-acquired: nothing would release it again.
			nctx.refcount++
			nctx.podRefReleased = false
			nctx.podRefBackstop = false
		}
		m.mu.Unlock()
		m.logger.Debug("duplicate pod_sandbox_start ignored", "sandbox_id", truncID(info.SandboxID))

		return true, nil
	}

	// SandboxChanged: kubelet replaced the sandbox for this pod
	// (network-config errors, OOM, systemd vs runtime fights). The new
	// sandbox often shares the netns inode in practice; re-attach at the
	// re-derived pod cgroup. Recorder map state is preserved.
	m.logger.Info("sandbox replaced for pod; re-attaching pod-level eBPF",
		"pod_uid", info.PodUID,
		"old_sandbox", nctx.sandboxID,
		"new_sandbox", info.SandboxID,
	)
	m.mu.Unlock()

	// attachPodLink links the new attach BEFORE closing the old link
	// (requires cgroup bpf_link multi-attach, Linux >= 5.7; the agent
	// already needs links): closing first leaves a window with no egress
	// filter on the pod cgroup while containers are running. On failure the
	// old link and state stay in place, so the pod keeps its filter. It also
	// hands the replaced sandbox's reference over to the new one (unless
	// that was already released), so the count never dips mid-replacement
	// and each SandboxChanged no longer leaks one.
	return true, m.attachPodLink(nctx, podCgroup, info)
}

// attachPodLink performs the AttachCgroup call and stores pod-attach state
// on nctx under m.mu. It is the single owner of nctx.podCgroupLink: the link
// it replaces (SandboxChanged, or a concurrent duplicate sandbox start) is
// closed here, and a link created for a context that was torn down in the
// meantime is closed instead of stored.
//
// Reference accounting: a sandbox holds one netns reference. If the context
// already holds a live sandbox reference (podAttached and not released) the
// new sandbox takes it over, so the count is unchanged; otherwise it adds
// one, for symmetry with Detach.
func (m *Manager) attachPodLink(nctx *NetnsContext, podCgroup string, info PodSandboxInfo) error {
	start := time.Now()

	m.mu.Lock()
	gone := nctx.tornDown || nctx.closed
	m.mu.Unlock()

	if gone {
		return errNetnsGone
	}

	link, err := nctx.ebpf.AttachCgroup(podCgroup)
	if err != nil {
		if m.netnsGone(nctx) {
			return errNetnsGone
		}

		return fmt.Errorf("attach pod cgroup %s: %w", podCgroup, err)
	}

	cgID, idErr := m.platform.CgroupID(podCgroup)
	if idErr != nil {
		closeLink(link)

		return fmt.Errorf("get pod cgroup id: %w", idErr)
	}

	// Route softirq-context fallbacks (when bpf_get_current_cgroup_id()
	// returns the pod cgroup id rather than a leaf container's id) to the
	// pod-shared DNS recorder, instead of letting them fall back to the
	// arbitrary first-registered recorder in lookupPacketRecorder.
	if nctx.sharedDNSRecorder != nil {
		nctx.mu.Lock()
		nctx.cgroupRecorders[cgID] = nctx.sharedDNSRecorder
		nctx.mu.Unlock()
	}

	// Pod-attach state is read under m.mu (attachEnforcer, sandbox
	// bookkeeping) and by other goroutines handling sibling events, so
	// it is written under m.mu as well. Refcount moves with it.
	m.mu.Lock()
	if nctx.tornDown || nctx.closed {
		m.mu.Unlock()
		closeLink(link)

		return errNetnsGone
	}

	oldLink := nctx.podCgroupLink
	oldCgID := nctx.podCgroupID
	holdsRef := nctx.podAttached && !nctx.podRefReleased

	nctx.podCgroupLink = link
	nctx.podCgroupID = cgID
	nctx.podCgroupPath = podCgroup
	nctx.podMissed = 0
	nctx.podUID = info.PodUID
	nctx.sandboxID = info.SandboxID
	nctx.podRefReleased = false
	nctx.podRefBackstop = false
	nctx.podAttached = true

	if !holdsRef {
		nctx.refcount++
	}
	m.mu.Unlock()

	// The replaced link (if any) is closed only now that the new one is in
	// place.
	if oldLink != nil {
		closeLink(oldLink)

		if oldCgID != cgID {
			nctx.mu.Lock()
			delete(nctx.cgroupRecorders, oldCgID)
			nctx.mu.Unlock()
		}
	}

	// Egress is live at the pod cgroup before any user container runs, so
	// arm the DNS attach-liveness signal here: leitwacht-initc (an init
	// container that carries no job env, so it never reaches Attach itself)
	// must be released as soon as the pod-level program is linked, or every
	// job pod would wait out its deadline. Known window: until the build
	// container's own Attach reconciles the netns to its policy, egress
	// runs under this audit-all placeholder (allowed and logged).
	nctx.egressAttached.Store(true)

	m.logger.Debug("pod cgroup link bound",
		"pod_uid", info.PodUID,
		"sandbox_id", truncID(info.SandboxID),
		"pod_cgroup", podCgroup,
		"duration_ms", time.Since(start).Milliseconds(),
	)

	return nil
}

// DetachPodSandbox releases the pod-level eBPF attach. Decrements refcount;
// triggers (deferred) teardown if the pod has no remaining real containers.
// No-op if no nctx matches the sandboxID — recovery may emit pod_sandbox_die
// for sandboxes that never produced a successful AttachPodSandbox.
func (m *Manager) DetachPodSandbox(podUID, sandboxID string) {
	m.releasePod(podUID, sandboxID)
	m.detachPodSandbox(podUID, sandboxID)
}

// detachPodSandbox is the teardown half of DetachPodSandbox, also used by
// the pod backstop (which keeps the pod's classification).
func (m *Manager) detachPodSandbox(podUID, sandboxID string) {
	m.detachPodSandboxRef(podUID, sandboxID, false)
}

// releasePodSandboxRef is the backstop's release of the sandbox's netns
// reference. The pod link stays open until refcount teardown. Idempotent:
// a later pod_sandbox_die (or SandboxChanged) will not release it again.
func (m *Manager) releasePodSandboxRef(podUID, sandboxID string) {
	m.detachPodSandboxRef(podUID, sandboxID, true)
}

func (m *Manager) detachPodSandboxRef(podUID, sandboxID string, backstop bool) {
	start := time.Now()

	m.mu.Lock()

	var target *NetnsContext

	for _, nctx := range m.netnsContexts {
		if nctx.sandboxID == sandboxID {
			target = nctx

			break
		}
	}

	if target == nil {
		m.mu.Unlock()

		return
	}

	if target.podRefReleased {
		// The backstop already released this sandbox's reference. Nothing
		// more to drop; teardown follows the remaining refcount.
		m.mu.Unlock()

		return
	}

	// Whoever releases the sandbox's reference (die event or backstop)
	// marks it released, so the other one, a duplicate die, or a
	// SandboxChanged that follows cannot release it a second time.
	target.podRefReleased = true
	target.podRefBackstop = backstop
	target.refcount--
	remaining := target.refcount
	teardown := remaining == 0

	lastContainer := teardown
	if teardown && target.inode != 0 && m.NetnsGrace > 0 {
		go m.deferredTeardown(target)

		teardown = false
	} else if teardown {
		m.forgetNetnsLocked(target)
	}

	m.mu.Unlock()

	// If this is the last container in the netns, stop the DNS flush goroutine
	// so the final snapshot captures all data. Symmetric with Detach.
	if lastContainer && target.dnsFlushCancel != nil && target.dnsFlushStarted.Load() {
		target.dnsFlushCancel()
		<-target.dnsFlushDone
		target.dnsFlushStarted.Store(false)
	}

	if teardown {
		m.teardownNetnsContext(target)
	}

	m.logger.Info("pod sandbox detached",
		"pod_uid", podUID,
		"sandbox_id", truncID(sandboxID),
		"refcount", remaining,
		"teardown", teardown,
		"duration_ms", time.Since(start).Milliseconds(),
	)
}

// staleSandboxMisses is how many consecutive ReapStalePodSandboxes sweeps
// must find a sandbox's pod cgroup gone before its reference is released.
const staleSandboxMisses = 2

// ReapStalePodSandboxes releases the sandbox reference of every pod whose
// cgroup no longer exists. A pod_sandbox_die event that was dropped under
// event-stream backpressure would otherwise leave the context, its pod-level
// link and its eBPF collection alive until the agent restarts. Call it from
// the same periodic reconcile that recovers missed container exits. Two
// consecutive misses are required (debounce against a cgroup that is only
// briefly unreadable). Returns the number of sandboxes released.
func (m *Manager) ReapStalePodSandboxes() int {
	type cand struct {
		podUID, sandboxID string
	}

	var stale []cand

	m.mu.Lock()

	for _, nctx := range m.netnsContexts {
		if !nctx.podAttached || nctx.podRefReleased || nctx.podCgroupPath == "" || nctx.tornDown {
			continue
		}

		id, err := m.platform.CgroupID(nctx.podCgroupPath)

		switch {
		case err == nil && id == nctx.podCgroupID:
			nctx.podMissed = 0

			continue
		case err != nil && !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, syscall.ENOTDIR):
			// Permission or I/O trouble says nothing about the pod: never
			// release on it.
			m.logger.Debug("reconcile: pod cgroup stat failed; not treating as gone",
				"pod_uid", nctx.podUID, "error", err)

			nctx.podMissed = 0

			continue
		}

		nctx.podMissed++
		if nctx.podMissed >= staleSandboxMisses {
			stale = append(stale, cand{podUID: nctx.podUID, sandboxID: nctx.sandboxID})
		}
	}
	m.mu.Unlock()

	for _, c := range stale {
		m.logger.Warn("reconcile: pod cgroup is gone but sandbox die was never seen; releasing",
			"pod_uid", c.podUID, "sandbox_id", truncID(c.sandboxID))
		m.DetachPodSandbox(c.podUID, c.sandboxID)
	}

	return len(stale)
}
