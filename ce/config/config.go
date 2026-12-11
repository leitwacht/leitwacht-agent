// Package config loads CE daemon configuration from environment
// variables. CE is intentionally backend-free, so the config has no
// gRPC/auth fields — RULES_PATH is the source of truth and the agent
// is otherwise self-contained.
package config

import (
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"gitlab.com/leitwacht/leitwacht-agent/agentcore/clusterdomain"
	"gitlab.com/leitwacht/leitwacht-agent/agentcore/enforcer"
)

// Config is the resolved CE daemon settings.
type Config struct {
	// Rule source.
	RulesPath string

	// Container runtime + scope mapping.
	ContainerRuntime   string // "docker" or "containerd"
	ContainerSocket    string
	ContainerdNS       string
	RunnerPodNamespace string // K8S namespace filter, comma-separated
	ScopeLabel         string // container label whose value selects a scope
	ScopeEnv           string // container env var whose value selects a scope (fallback)

	// Enforcement defaults.
	DefaultAction      string // "block" | "audit" | "allow" — fallback when no scope matches
	UnknownProjectMode string // "enforce" (default — apply DefaultAction) | "pass" (passive-only, no checks)
	DNSUpstream        string
	TrustedCIDRs       string
	// DNSExpansionSuppression: "structural" (default) drops the event for
	// search-list expansions of public-looking domains under ClusterDomain
	// that the cluster DNS confirms do not exist; "off" treats them like any
	// other query.
	DNSExpansionSuppression string
	// DNSCacheSize is the per-netns DNS positive-answer cache capacity in
	// entries (default 1024); 0 disables the cache.
	DNSCacheSize int
	// ClusterDomain is the Kubernetes cluster domain (never derived from the
	// container's search list).
	ClusterDomain    string
	CredwatchEnabled bool
	CredwatchPaths   string // comma-separated path suffixes to watch
	CredwatchExclude string // comma-separated path suffixes to exclude (no event, no enforcement)
	// CredwatchReportOnly: comma-separated suffixes reported when opened
	// but never denied or killed on, even in enforce mode.
	CredwatchReportOnly string
	ProcMemEnabled      bool
	RecordEnvNames      bool // when true, attach env-var NAMES (never values) to each Violation report
	MaxConcurrentEnf    int
	EventBuffer         int           // size of the watcher's event channel; back-pressures containerd subscriptions when full
	NetnsGrace          time.Duration // how long a netns context survives after its last container detaches
	RequireJobLabels    bool          // K8s: never attach pods whose sandbox lacks the runner's job labels
	PodJobGrace         time.Duration // K8s: detach pods that never produce a build container within this long; 0 disables
	FreezeTimeout       time.Duration // pre-attach container freeze budget; 0 disables the freeze
	FreezeStateDir      string        // where freeze markers are persisted for crash recovery; empty = built-in default
	BucketInterval      time.Duration

	// Sinks.
	StdoutEnabled  bool
	PromEnabled    bool
	PromAddr       string // ":9090"
	WebhookURL     string
	WebhookAuth    string // "Bearer ..." passed verbatim if non-empty
	WebhookTimeout time.Duration

	// BuildKit step attribution. Optional — empty BuildkitGRPCAddr
	// disables the whole subsystem and the agent behaves exactly
	// as it did before BuildKit attribution existed. When set, the
	// agent subscribes to the buildkitd Control gRPC for build
	// session/vertex metadata. BuildkitCgroupPaths is the
	// comma-separated list of cgroup-parent directories to watch
	// for RUN-container creates — usually the host-side path of
	// buildkitd's per-build cgroup tree. Glob patterns are
	// expanded at startup (one `*` per directory level). Each path
	// must be dedicated to buildkitd's RUN cgroups: every descendant
	// is treated as a build step, so the pre-bind SYN hold and
	// enforcement apply to all of them.
	BuildkitGRPCAddr    string
	BuildkitCgroupPaths string

	// BuildKit Control connection TLS (LEITWACHT_CE_BUILDKIT_TLS_*).
	// CA verifies buildkitd; Cert+Key (both or neither) are the mTLS
	// client pair; ServerName overrides SNI/verification name.
	BuildkitTLSCA         string
	BuildkitTLSCert       string
	BuildkitTLSKey        string
	BuildkitTLSServerName string

	// BuildkitRequireCIMetadata, when true, makes the agent refuse
	// any Solve session whose FrontendAttrs lack all of
	// BuildkitRequiredAttrs. RUN cgroups linked to a refused session
	// are SIGKILLed via cgroup.kill the moment they appear, so the
	// build fails before any egress happens. Default false — back-
	// compat. Recommended ON for the persistent K8s buildkitd
	// pattern where every CI job is expected to inject CI metadata
	// via --build-arg LEITWACHT_CI_*=...; turning this on prevents
	// builds that skipped the metadata from running unattributed.
	BuildkitRequireCIMetadata bool

	// BuildkitRequiredAttrs is the comma-separated list of
	// LEITWACHT_CI_* env keys a session's FrontendAttrs must carry
	// to pass the kill-switch when BuildkitRequireCIMetadata=true.
	// Empty means the default of "LEITWACHT_CI_PROJECT_PATH" — the
	// minimum needed for server-side routing. Operators can require
	// more (e.g., "LEITWACHT_CI_PROJECT_PATH,LEITWACHT_CI_JOB_ID")
	// if they want stricter policy.
	BuildkitRequiredAttrs string

	// BuildkitDisableCgroupAttach, when true, skips the manager-side
	// eBPF attach at the BuildKit RUN-step cgroup parents. The agent
	// still subscribes to buildkitd's Control gRPC and tracks
	// sessions + vertices in the registry, but no egress observation
	// happens for RUN-step processes — which means no per-RUN-step
	// attribution and no kill-switch enforcement on egress.
	//
	// Operators set this when running on a kernel/runtime combo
	// where attaching cgroup_skb at /sys/fs/cgroup/buildkit fails
	// (e.g. cgroup v1, container-isolated cgroup namespaces) and
	// they prefer observability-only mode over startup errors. The
	// kill-switch on missing CI metadata (BuildkitRequireCIMetadata)
	// still functions because it acts at registry time, not at
	// cgroup-attach time.
	BuildkitDisableCgroupAttach bool

	// BuildkitDenyVertexPatterns is a comma-separated list of
	// regular expressions evaluated against each BuildKit vertex's
	// Name (e.g. "[stage 2/5] RUN apk add curl"). A match SIGKILLs
	// the RUN cgroup via cgroup.kill before any egress can happen —
	// same mechanism as BuildkitRequireCIMetadata. Server-distributed
	// policy rules with PatternType=build_vertex+Action=deny populate
	// the same kill-switch via the EE-side rule fetch; CE installs
	// can pin a static set via this env var.
	//
	// Examples:
	//   LEITWACHT_CE_BUILDKIT_DENY_VERTEX_PATTERNS="^\\[.*\\] RUN npm install"
	//   LEITWACHT_CE_BUILDKIT_DENY_VERTEX_PATTERNS="apt-get,curl https?://"
	BuildkitDenyVertexPatterns string

	// BuildkitEnforcement is the egress mode for BuildKit RUN steps
	// (LEITWACHT_CE_BUILDKIT_ENFORCEMENT, i.e. buildkit.enforcement):
	//
	//   audit   (default) record every connection, drop nothing
	//   shadow  pass everything, record would_block for connections the
	//           project's rules would deny
	//   enforce drop connections the project's rules deny
	//
	// shadow and enforce limitations:
	//   - domain (fqdn) rules are enforced only while the build DNS proxy
	//     is active (BuildkitDNSProxy); otherwise just the IP/CIDR rules
	//     apply (the agent logs an Error once per policy version and flags
	//     the rows fqdn_rules_inactive), so allow the destinations by
	//     address or enable the proxy;
	//   - port 53 from a RUN step is allowed only to LEITWACHT_CE_DNS_UPSTREAM
	//     (any other resolver is dropped / would_block as a DNS bypass),
	//     independent of trusted networks and rules (the pin precedes the
	//     rules, so an explicit deny on the upstream IP:53 is overridden).
	//     It must be the resolver buildkitd's RUN steps actually use
	//     (buildkitd's resolv.conf or [dns]), else every build's DNS is
	//     flagged or dropped as a bypass; hostnames are skipped (Warn);
	//   - requires BPF cgroup_skb with spin locks and map-in-map (Linux
	//     5.10 or newer); the RUN-step cgroup level is found in the kernel
	//     from the configured cgroup paths, a layout that does not match
	//     runs in audit (rows carry run_level_mismatch).
	//
	// It applies to RUN steps of scopes whose effective action is block;
	// audit/allow scopes always run in audit. A RUN step that cannot be
	// tied to exactly one project (unattributed, or candidates across
	// projects) is always audit, never blocked, never killed (see
	// BuildkitKillOnUnattributed).
	BuildkitEnforcement string

	// BuildkitDNSProxy enables the build DNS proxy
	// (LEITWACHT_CE_BUILDKIT_DNS_PROXY, default false) so domain (fqdn)
	// rules apply to BuildKit RUN steps. A proxy bound inside the
	// buildkitd pod's network namespace answers the RUN steps' DNS; a
	// cgroup sock_addr redirect (connect4/sendmsg4/recvmsg4 at the
	// BuildKit cgroup parents) sends their port-53 traffic to it without
	// changing buildkitd's or the RUN steps' resolver configuration.
	//
	//   - allowed names seed the step's allow set, denied/unmatched names
	//     are answered by the rule's resolution (enforce) or recorded as
	//     dns_would_block (shadow); audit and unbound steps are answered
	//     normally. Never fail-closed.
	//   - WARNING: once it is on, names that were only reachable through IP
	//     or trusted-network rules (registry mirrors, *.svc names) are
	//     sinkholed in enforce unless an fqdn allow rule names them.
	//   - the proxy's netns is taken from a live process inside a RUN
	//     cgroup (never from a process name alone: CI jobs control theirs);
	//     BuildkitDNSProcCgroup additionally lets it bind before the first
	//     RUN step. The redirect is enabled only after a RUN process was
	//     seen in that netns, then stays on between steps; RUN processes
	//     in several netns, or a netns that keeps changing, latch it off
	//     (retried after 10 minutes). Kernels without bpf_get_netns_cookie
	//     for cgroup_skb (a Warn is logged) only keep the upstream-only
	//     port-53 pin: v4-mapped and raw-socket queries to the configured
	//     upstream are then not caught. When buildkitd restarts the proxy is rebound; while
	//     unbound DNS goes to LEITWACHT_CE_DNS_UPSTREAM directly and rows
	//     carry fqdn_rules_inactive. While it is on, port 53 from RUN
	//     steps to anything but the proxy is dropped (enforce) /
	//     would_block (shadow), including v4-mapped and raw-socket queries.
	//   - seeded addresses have no TTL (LRU eviction only), as for pods.
	//   - needs the agent to see buildkitd (hostPID) and the DNS PID
	//     tracker; RUN steps must share buildkitd's netns (BuildKit's
	//     default host network mode). CNI/bridge-mode buildkitd is
	//     IP-rules-only.
	//   - LEITWACHT_CE_DNS_UPSTREAM must be the resolver buildkitd's RUN
	//     steps use; queries are forwarded to it.
	BuildkitDNSProxy bool

	// BuildkitDNSProc is the process name used, together with
	// BuildkitDNSProcCgroup, to find buildkitd before a RUN step exists
	// (LEITWACHT_CE_BUILDKIT_DNS_PROC, default "buildkitd"). Never trusted
	// alone.
	BuildkitDNSProc string

	// BuildkitDNSProcCgroup identifies buildkitd's pod so the proxy can
	// bind before the first RUN step: a full pod UID or an absolute cgroup
	// path (LEITWACHT_CE_BUILDKIT_DNS_PROC_CGROUP; other values are
	// rejected). Default empty, recommended: the proxy binds at the first
	// RUN step and then stays bound between steps. It breaks when the pod
	// is recreated unless updated.
	BuildkitDNSProcCgroup string

	// BuildkitDNSListen is the proxy's IPv4 address:port inside the
	// buildkitd netns (LEITWACHT_CE_BUILDKIT_DNS_LISTEN, default
	// 127.0.0.153:15354).
	BuildkitDNSListen string

	// BuildkitKillOnUnattributed opts in to the fail-closed kill switch
	// (LEITWACHT_CE_BUILDKIT_KILL_ON_UNATTRIBUTED, default false): with
	// require-CI-metadata or deny patterns configured, RUN cgroups that
	// cannot be attributed are SIGKILLed. By default they are flagged
	// (build_flag on the row) and left running in audit. This does NOT
	// cover a definite deny-pattern match on a single exactly-linked
	// vertex: that is explicit operator policy and always kills.
	BuildkitKillOnUnattributed bool

	// BuildkitMaxSessionAge bounds how long a BuildKit session that
	// never reported completion stays tracked (LEITWACHT_CE_BUILDKIT_MAX_SESSION_AGE,
	// default 6h). Zero or negative keeps the default.
	BuildkitMaxSessionAge time.Duration

	// Logging.
	LogLevel string
}

// Load reads environment variables with the LEITWACHT_CE_ prefix and
// returns a populated Config. Missing optional values fall back to the
// defaults documented in ce/SCHEMA.md.
func Load() (*Config, error) {
	c := &Config{
		RulesPath:          envOr("LEITWACHT_CE_RULES_PATH", "/etc/leitwacht/rules.yaml"),
		ContainerRuntime:   envOr("LEITWACHT_CE_CONTAINER_RUNTIME", "containerd"),
		ContainerSocket:    os.Getenv("LEITWACHT_CE_CONTAINER_SOCKET"),
		ContainerdNS:       envOr("LEITWACHT_CE_CONTAINERD_NS", "k8s.io"),
		RunnerPodNamespace: os.Getenv("LEITWACHT_CE_RUNNER_POD_NAMESPACE"),
		ScopeLabel:         envOr("LEITWACHT_CE_SCOPE_LABEL", "leitwacht.eu/scope"),
		ScopeEnv:           envOr("LEITWACHT_CE_SCOPE_ENV", "LEITWACHT_SCOPE"),
		DefaultAction:      envOr("LEITWACHT_CE_DEFAULT_ACTION", "block"),
		UnknownProjectMode: envOr("LEITWACHT_CE_UNKNOWN_PROJECT", "enforce"),
		// DNSUpstream is intentionally required: defaulting to public
		// resolvers (1.1.1.1, 8.8.8.8) would leak every CI job's DNS
		// queries to a third party and bypass cluster-internal DNS
		// (e.g., kube-dns / CoreDNS for *.svc.cluster.local). Operators
		// must point this at their own resolver — typically the kube-
		// dns ClusterIP on K8s or the host's recursive resolver on
		// bare metal.
		DNSUpstream:                os.Getenv("LEITWACHT_CE_DNS_UPSTREAM"),
		TrustedCIDRs:               os.Getenv("LEITWACHT_CE_TRUSTED_CIDRS"),
		DNSExpansionSuppression:    envOr("LEITWACHT_CE_DNS_EXPANSION_SUPPRESSION", "structural"),
		ClusterDomain:              envOr("LEITWACHT_CE_CLUSTER_DOMAIN", "cluster.local"),
		CredwatchPaths:             envOr("LEITWACHT_CE_CREDWATCH_PATHS", defaultCredwatchPaths),
		CredwatchExclude:           envOr("LEITWACHT_CE_CREDWATCH_EXCLUDE", defaultCredwatchExclude),
		CredwatchReportOnly:        envOr("LEITWACHT_CE_CREDWATCH_REPORT_ONLY_PATHS", defaultCredwatchReportOnly),
		PromAddr:                   envOr("LEITWACHT_CE_PROM_ADDR", ":9090"),
		WebhookURL:                 os.Getenv("LEITWACHT_CE_WEBHOOK_URL"),
		WebhookAuth:                os.Getenv("LEITWACHT_CE_WEBHOOK_AUTH"),
		BuildkitGRPCAddr:           os.Getenv("LEITWACHT_CE_BUILDKIT_GRPC_ADDR"),
		BuildkitCgroupPaths:        os.Getenv("LEITWACHT_CE_BUILDKIT_CGROUP_PATHS"),
		BuildkitTLSCA:              os.Getenv("LEITWACHT_CE_BUILDKIT_TLS_CA"),
		BuildkitTLSCert:            os.Getenv("LEITWACHT_CE_BUILDKIT_TLS_CERT"),
		BuildkitTLSKey:             os.Getenv("LEITWACHT_CE_BUILDKIT_TLS_KEY"),
		BuildkitTLSServerName:      os.Getenv("LEITWACHT_CE_BUILDKIT_TLS_SERVER_NAME"),
		BuildkitRequiredAttrs:      os.Getenv("LEITWACHT_CE_BUILDKIT_REQUIRED_ATTRS"),
		BuildkitDenyVertexPatterns: os.Getenv("LEITWACHT_CE_BUILDKIT_DENY_VERTEX_PATTERNS"),
		BuildkitEnforcement:        strings.ToLower(strings.TrimSpace(envOr("LEITWACHT_CE_BUILDKIT_ENFORCEMENT", "audit"))),
		LogLevel:                   envOr("LEITWACHT_CE_LOG_LEVEL", "info"),
	}

	var err error

	c.CredwatchEnabled, err = envBool("LEITWACHT_CE_CREDWATCH_ENABLED", false)
	if err != nil {
		return nil, err
	}
	c.ProcMemEnabled, err = envBool("LEITWACHT_CE_PROC_MEM_ENABLED", false)
	if err != nil {
		return nil, err
	}
	c.RecordEnvNames, err = envBool("LEITWACHT_CE_RECORD_ENV_NAMES", false)
	if err != nil {
		return nil, err
	}
	c.StdoutEnabled, err = envBool("LEITWACHT_CE_STDOUT_ENABLED", true)
	if err != nil {
		return nil, err
	}
	c.PromEnabled, err = envBool("LEITWACHT_CE_PROM_ENABLED", true)
	if err != nil {
		return nil, err
	}
	c.BuildkitRequireCIMetadata, err = envBool("LEITWACHT_CE_BUILDKIT_REQUIRE_CI_METADATA", false)
	if err != nil {
		return nil, err
	}
	c.BuildkitDisableCgroupAttach, err = envBool("LEITWACHT_CE_BUILDKIT_DISABLE_CGROUP_ATTACH", false)
	if err != nil {
		return nil, err
	}
	c.BuildkitKillOnUnattributed, err = envBool("LEITWACHT_CE_BUILDKIT_KILL_ON_UNATTRIBUTED", false)
	if err != nil {
		return nil, err
	}
	c.BuildkitDNSProxy, err = envBool("LEITWACHT_CE_BUILDKIT_DNS_PROXY", false)
	if err != nil {
		return nil, err
	}
	c.BuildkitDNSProc = envOr("LEITWACHT_CE_BUILDKIT_DNS_PROC", "buildkitd")
	c.BuildkitDNSProcCgroup = os.Getenv("LEITWACHT_CE_BUILDKIT_DNS_PROC_CGROUP")
	c.BuildkitDNSListen = envOr("LEITWACHT_CE_BUILDKIT_DNS_LISTEN", "127.0.0.153:15354")
	c.BuildkitMaxSessionAge, err = envDuration("LEITWACHT_CE_BUILDKIT_MAX_SESSION_AGE", 6*time.Hour)
	if err != nil {
		return nil, err
	}

	c.MaxConcurrentEnf, err = envInt("LEITWACHT_CE_MAX_CONCURRENT", 64)
	if err != nil {
		return nil, err
	}
	c.EventBuffer, err = envInt("LEITWACHT_CE_EVENT_BUFFER", 64)
	if err != nil {
		return nil, err
	}
	c.DNSCacheSize, err = envInt("LEITWACHT_CE_DNS_CACHE_SIZE", enforcer.DefaultDNSCacheSize)
	if err != nil {
		return nil, err
	}

	bucket, err := envDuration("LEITWACHT_CE_BUCKET_INTERVAL", 5*time.Minute) //nolint:govet // err is re-declared intentionally to keep the err-check pattern uniform across envBool/envInt/envDuration above
	if err != nil {
		return nil, err
	}
	c.BucketInterval = bucket

	grace, err := envDuration("LEITWACHT_CE_NETNS_GRACE", 30*time.Second)
	if err != nil {
		return nil, err
	}
	c.NetnsGrace = grace

	c.RequireJobLabels, err = envBool("LEITWACHT_CE_REQUIRE_JOB_LABELS", false)
	if err != nil {
		return nil, err
	}

	podGrace, err := envDuration("LEITWACHT_CE_POD_JOB_GRACE", 15*time.Minute)
	if err != nil {
		return nil, err
	}
	c.PodJobGrace = podGrace

	freeze, err := envDuration("LEITWACHT_CE_FREEZE_TIMEOUT", 5*time.Second)
	if err != nil {
		return nil, err
	}
	c.FreezeTimeout = freeze
	c.FreezeStateDir = os.Getenv("LEITWACHT_CE_FREEZE_STATE_DIR")

	wto, err := envDuration("LEITWACHT_CE_WEBHOOK_TIMEOUT", 5*time.Second)
	if err != nil {
		return nil, err
	}
	c.WebhookTimeout = wto

	// Canonicalise enum values so every downstream comparison against the
	// lowercase policy constants sees "block", never "Block"/" BLOCK ".
	c.DefaultAction = strings.ToLower(strings.TrimSpace(c.DefaultAction))
	c.UnknownProjectMode = strings.ToLower(strings.TrimSpace(c.UnknownProjectMode))

	if err := c.Validate(); err != nil {
		return nil, err
	}
	return c, nil
}

// Validate returns an error if the config is internally inconsistent or
// required fields are missing.
func (c *Config) Validate() error {
	if c.RulesPath == "" {
		return errors.New("LEITWACHT_CE_RULES_PATH is required")
	}
	if c.DNSUpstream == "" {
		return errors.New("LEITWACHT_CE_DNS_UPSTREAM is required " +
			"(comma-separated host:port list — point at your cluster DNS, " +
			"e.g., the kube-dns ClusterIP, not a public resolver)")
	}
	if c.ContainerRuntime != "docker" && c.ContainerRuntime != "containerd" {
		return fmt.Errorf("LEITWACHT_CE_CONTAINER_RUNTIME = %q (must be docker|containerd)",
			c.ContainerRuntime)
	}
	// containerd in the CRI namespace (k8s.io) is Kubernetes. Without a pod
	// namespace filter the watcher inspects every pod on the node
	// (kube-system, cluster DNS, ...), so it must be set explicitly. Plain
	// containerd in another namespace (nerdctl, ctr) keeps "empty = no filter".
	if c.ContainerRuntime == "containerd" && c.ContainerdNS == "k8s.io" && strings.Trim(strings.ReplaceAll(c.RunnerPodNamespace, ",", ""), " \t") == "" {
		return errors.New("LEITWACHT_CE_RUNNER_POD_NAMESPACE is required with the containerd runtime in the k8s.io namespace (Kubernetes; LEITWACHT_CE_CONTAINER_RUNTIME, LEITWACHT_CE_CONTAINERD_NS) " +
			"(helm value containerd.runnerPodNamespace): set it to the namespace(s) your CI job pods run in, " +
			"comma-separated; empty would attach the agent to every pod on the node")
	}
	switch strings.ToLower(c.DefaultAction) {
	case "allow", "block", "audit":
	default:
		return fmt.Errorf("LEITWACHT_CE_DEFAULT_ACTION = %q (must be allow|block|audit)",
			c.DefaultAction)
	}
	switch strings.ToLower(c.UnknownProjectMode) {
	case "enforce", "pass":
	default:
		return fmt.Errorf("LEITWACHT_CE_UNKNOWN_PROJECT = %q (must be enforce|pass)",
			c.UnknownProjectMode)
	}
	switch c.BuildkitEnforcement {
	case "", "audit", "shadow", "enforce":
	default:
		return fmt.Errorf("LEITWACHT_CE_BUILDKIT_ENFORCEMENT = %q (must be audit|shadow|enforce)",
			c.BuildkitEnforcement)
	}
	if (c.BuildkitTLSCert == "") != (c.BuildkitTLSKey == "") {
		return errors.New("LEITWACHT_CE_BUILDKIT_TLS_CERT and LEITWACHT_CE_BUILDKIT_TLS_KEY must be set together")
	}
	if c.BuildkitTLSEnabled() && strings.HasPrefix(c.BuildkitGRPCAddr, "unix:") {
		return errors.New("LEITWACHT_CE_BUILDKIT_TLS_* cannot be combined with a unix:// " +
			"LEITWACHT_CE_BUILDKIT_GRPC_ADDR (buildkitd serves unix sockets in plaintext)")
	}
	if c.MaxConcurrentEnf < 1 {
		return fmt.Errorf("LEITWACHT_CE_MAX_CONCURRENT = %d (must be >= 1)", c.MaxConcurrentEnf)
	}
	if c.EventBuffer < 1 {
		return fmt.Errorf("LEITWACHT_CE_EVENT_BUFFER = %d (must be >= 1)", c.EventBuffer)
	}
	if c.BucketInterval <= 0 {
		return fmt.Errorf("LEITWACHT_CE_BUCKET_INTERVAL = %s (must be > 0)", c.BucketInterval)
	}
	if c.NetnsGrace < 0 {
		return fmt.Errorf("LEITWACHT_CE_NETNS_GRACE = %s (must be >= 0)", c.NetnsGrace)
	}
	if c.PodJobGrace < 0 {
		return fmt.Errorf("LEITWACHT_CE_POD_JOB_GRACE = %s (must be >= 0; 0 disables the backstop)", c.PodJobGrace)
	}
	if c.FreezeTimeout < 0 {
		return fmt.Errorf("LEITWACHT_CE_FREEZE_TIMEOUT = %s (must be >= 0; 0 disables the pre-attach freeze)", c.FreezeTimeout)
	}
	cd, err := clusterdomain.Normalize(c.ClusterDomain)
	if err != nil {
		return fmt.Errorf("LEITWACHT_CE_CLUSTER_DOMAIN: %w", err)
	}

	c.ClusterDomain = cd

	if c.DNSExpansionSuppression != "structural" && c.DNSExpansionSuppression != "off" {
		return fmt.Errorf("LEITWACHT_CE_DNS_EXPANSION_SUPPRESSION = %q (must be \"structural\" or \"off\")", c.DNSExpansionSuppression)
	}
	if c.DNSCacheSize < 0 {
		return fmt.Errorf("LEITWACHT_CE_DNS_CACHE_SIZE = %d (must be >= 0; 0 disables the cache)", c.DNSCacheSize)
	}
	if err := validateCIDRList(c.TrustedCIDRs); err != nil {
		return fmt.Errorf("LEITWACHT_CE_TRUSTED_CIDRS: %w", err)
	}
	return nil
}

// validateCIDRList ensures every comma-separated entry parses as a
// CIDR. Empty input is valid. Called from Validate so misconfigured
// CIDRs surface at boot rather than silently leaving an enforcement
// gap (the runtime parse function logs and skips invalid entries).
func validateCIDRList(raw string) error {
	if raw == "" {
		return nil
	}
	for _, s := range strings.Split(raw, ",") {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if _, _, err := net.ParseCIDR(s); err != nil {
			return fmt.Errorf("invalid CIDR %q: %w", s, err)
		}
	}
	return nil
}

func envOr(key, def string) string {
	if v, ok := os.LookupEnv(key); ok {
		return v
	}
	return def
}

// envBool reads a boolean from the environment. Unset → default;
// recognised value → that value; anything else → error so an operator
// typo like LEITWACHT_CE_PROM_ENABLED=yess surfaces at boot rather
// than silently falling back to the default.
func envBool(key string, def bool) (bool, error) {
	v, ok := os.LookupEnv(key)
	if !ok {
		return def, nil
	}
	switch strings.ToLower(v) {
	case "1", "true", "yes", "on":
		return true, nil
	case "0", "false", "no", "off", "":
		return false, nil
	default:
		return false, fmt.Errorf("%s = %q (must be one of: 1, true, yes, on, 0, false, no, off)", key, v)
	}
}

// envInt — same fail-fast posture as envBool. Unparseable strings
// are operator errors, not silent defaults.
func envInt(key string, def int) (int, error) {
	v, ok := os.LookupEnv(key)
	if !ok {
		return def, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return 0, fmt.Errorf("%s = %q: %w", key, v, err)
	}
	return n, nil
}

func envDuration(key string, def time.Duration) (time.Duration, error) {
	v, ok := os.LookupEnv(key)
	if !ok {
		return def, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return 0, fmt.Errorf("%s: %w", key, err)
	}
	return d, nil
}

const defaultCredwatchPaths = "/.aws/credentials,/.ssh/id_rsa,/.ssh/id_ed25519,/.ssh/id_ecdsa," +
	"/.ssh/config,/.ssh/authorized_keys," +
	"/.kube/config,/.git-credentials," +
	"/.config/gcloud/application_default_credentials.json,/.vault-token," +
	"/.config/gcloud/credentials.db,/.azure/accessTokens.json," +
	"/.terraform.d/credentials.tfrc.json," +
	"/secrets/vault_token,/rancher/k3s/k3s.yaml"

// Registry-login files: routinely read by package managers and image
// pulls, so by default they are reported when opened but never denied
// and never kill the container, even in enforce mode.
const defaultCredwatchReportOnly = "/.docker/config.json,/.npmrc,/.netrc,/.pypirc"

// Suffixes with no event and no enforcement at all. Empty by default.
const defaultCredwatchExclude = ""

// BuildkitTLSEnabled reports whether any BuildKit TLS option is set.
func (c *Config) BuildkitTLSEnabled() bool {
	return c.BuildkitTLSCA != "" || c.BuildkitTLSCert != "" ||
		c.BuildkitTLSKey != "" || c.BuildkitTLSServerName != ""
}
