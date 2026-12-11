package handler

import (
	"context"
	"testing"
	"time"

	"gitlab.com/leitwacht/leitwacht-agent/agentcore/watcher"
)

const podTestUID = "11111111-2222-3333-4444-555555555555"

func sandboxEvent(labels map[string]string) watcher.ContainerEvent {
	l := map[string]string{
		"io.kubernetes.pod.uid":       podTestUID,
		"io.kubernetes.pod.name":      "some-pod",
		"io.kubernetes.pod.namespace": "ci",
	}
	for k, v := range labels {
		l[k] = v
	}

	return watcher.ContainerEvent{
		Action: "pod_sandbox_start", ContainerID: "sandbox-0000000001", PodUID: podTestUID, Labels: l,
	}
}

func TestPodSandboxClassification(t *testing.T) {
	cases := []struct {
		name   string
		labels map[string]string
		want   string
	}{
		{"job id label", map[string]string{"job.runner.gitlab.com/id": "42"}, "job"},
		{"project id label", map[string]string{"project.runner.gitlab.com/id": "7"}, "job"},
		{"no labels (manager or older runner)", nil, "unknown"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := newRig(t, "audit", nil, false, 8)
			r.h.HandlePodSandboxStart(context.Background(), sandboxEvent(tc.labels))

			got, ok := r.mgr.PodClassOf(podTestUID)
			if !ok || got != tc.want {
				t.Fatalf("class = %q (tracked=%v), want %q", got, ok, tc.want)
			}

			r.h.HandlePodSandboxDie(context.Background(), sandboxEvent(tc.labels))

			if _, ok := r.mgr.PodClassOf(podTestUID); ok {
				t.Fatal("pod state not cleared by pod_sandbox_die")
			}
		})
	}
}

func TestHandleStartWithProjectPathMarksBuild(t *testing.T) {
	r := newRig(t, "audit", nil, false, 8)
	r.mgr.PodJobGrace = time.Hour // armed timer must be cancelled by the build start

	r.h.HandlePodSandboxStart(context.Background(), sandboxEvent(nil))

	if !r.mgr.PodTimerArmed(podTestUID) {
		t.Fatal("unknown pod should have a grace timer armed")
	}

	ev := startEvent("ctr-pod-build-0001", 4201)
	ev.Labels = sandboxEvent(nil).Labels
	r.h.HandleStart(context.Background(), ev)

	if r.mgr.PodTimerArmed(podTestUID) {
		t.Fatal("grace timer still armed after a build container started (ObservePodBuild not called)")
	}
}

// Recovery replays sandboxes first: the sandbox is classified, then its
// sibling joins the already-tracked pod (no second classification).
func TestRecoverySandboxThenSibling(t *testing.T) {
	r := newRig(t, "audit", nil, false, 8)
	r.mgr.PodJobGrace = time.Hour

	r.h.HandlePodSandboxStart(context.Background(), sandboxEvent(nil))
	r.h.HandleSiblingStart(context.Background(), watcher.ContainerEvent{
		Action: "sibling_start", ContainerID: "sibling-000000001", PID: 4301,
		Labels: sandboxEvent(nil).Labels,
	})

	if got, _ := r.mgr.PodClassOf(podTestUID); got != "unknown" || !r.mgr.PodTimerArmed(podTestUID) {
		t.Fatalf("class=%q armed=%v, want unknown with timer", got, r.mgr.PodTimerArmed(podTestUID))
	}

	if st := r.mgr.PodBackstopStats(); st.UnknownPods != 1 {
		t.Fatalf("stats=%+v, want one tracked pod", st)
	}
}

// A job-labelled sandbox recovered after its sibling still upgrades the pod.
func TestRecoverySiblingThenJobSandbox(t *testing.T) {
	r := newRig(t, "audit", nil, false, 8)
	r.mgr.PodJobGrace = time.Hour

	r.h.HandleSiblingStart(context.Background(), watcher.ContainerEvent{
		Action: "sibling_start", ContainerID: "sibling-000000002", PID: 4302,
		Labels: sandboxEvent(nil).Labels,
	})

	r.h.HandlePodSandboxStart(context.Background(),
		sandboxEvent(map[string]string{"job.runner.gitlab.com/id": "9"}))

	if got, _ := r.mgr.PodClassOf(podTestUID); got != "job" || r.mgr.PodTimerArmed(podTestUID) {
		t.Fatalf("class=%q armed=%v, want job without timer", got, r.mgr.PodTimerArmed(podTestUID))
	}
}

func TestRequireJobLabelsHandlerIgnoresUnlabelledPod(t *testing.T) {
	r := newRig(t, "audit", nil, false, 8)
	r.mgr.RequireJobLabels = true

	r.h.HandlePodSandboxStart(context.Background(), sandboxEvent(nil))

	if got, _ := r.mgr.PodClassOf(podTestUID); got != "ignored" || r.mgr.PodTimerArmed(podTestUID) {
		t.Fatalf("class=%q armed=%v, want ignored without timer", got, r.mgr.PodTimerArmed(podTestUID))
	}

	r.h.HandleSiblingStart(context.Background(), watcher.ContainerEvent{
		Action: "sibling_start", ContainerID: "sibling-000000003", PID: 4303, Labels: sandboxEvent(nil).Labels,
	})

	if r.mgr.IsEnforced("sibling-000000003") {
		t.Fatal("sibling of an ignored pod was attached")
	}

	ev := startEvent("ctr-ignored-build-01", 4304)
	ev.Labels = sandboxEvent(nil).Labels
	r.h.HandleStart(context.Background(), ev)

	if !r.mgr.IsEnforced("ctr-ignored-build-01") {
		t.Fatal("build container in an ignored pod must still be attached")
	}

	r.h.HandlePodSandboxStart(context.Background(),
		sandboxEvent(map[string]string{"job.runner.gitlab.com/id": "1"}))
}
