// Package config defines the YAML-backed configuration types and
// loading logic for llm-cluster-router. The types are exported so
// they can be consumed by the router, health, and proxy packages.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/nfsarch33/llm-cluster-router/internal/health"
	"gopkg.in/yaml.v3"
)

// Config is the top-level router configuration loaded from YAML.
type Config struct {
	Listen string `yaml:"listen"`
	// PIILocalRule governs the personal-payload routing constraint:
	//   ""  or "auto"  — armed only when at least one node carries
	//                     pii_local: true (the safe default: configs
	//                     without a marked node route exactly as before).
	//   "enforce"      — ALWAYS armed; if no node carries pii_local the
	//                     router REFUSES personal payloads (fail closed)
	//                     rather than letting them reach the cloud.
	//   "off"          — detection stays observability-only.
	PIILocalRule string `yaml:"pii_local_rule"`
	// MetricsAddr is where the Prometheus exposition listener binds.
	// Omitted selects DefaultMetricsAddr; a host-less value like ":9091"
	// binds LOOPBACK, not every interface. See DiagnosticListenAddr for
	// why, and for how to opt back out.
	MetricsAddr string `yaml:"metrics_addr"`
	// DebugAddr is where the net/http/pprof listener binds. Omitted
	// leaves pprof OFF, which is the existing default and is kept: an
	// endpoint that dumps the heap and blocks on demand should be
	// switched on deliberately, not merely moved somewhere safer. When
	// it IS set, a host-less value like ":6060" binds loopback. See
	// DiagnosticListenAddr.
	DebugAddr string `yaml:"debug_addr"`
	LogLevel  string `yaml:"log_level"`
	AuthToken string `yaml:"auth_token"`
	// CustomerTokens maps router credentials to the "customer" workload
	// class: a request bearing one of these tokens is class customer,
	// every other valid token is internal. The class is derived from
	// credentials only — never from a caller-set header.
	CustomerTokens []string `yaml:"customer_tokens"`
	// SlackWebhookURL, when non-empty, is the Slack Incoming Webhook URL the
	// router posts quota-fallback alerts to. The webhook URL is loaded from
	// the LLM_ROUTER_SLACK_WEBHOOK_URL env var at startup; the YAML field is
	// reserved for future first-class config support.
	SlackWebhookURL string `yaml:"slack_webhook_url"`
	// SlackChannel, when non-empty, overrides the Slack Incoming Webhook's
	// default channel. Empty means use the webhook's default.
	SlackChannel string          `yaml:"slack_channel"`
	Defaults     Defaults        `yaml:"defaults"`
	HealthCheck  HealthConfig    `yaml:"health_check"`
	FairShare    FairShareConfig `yaml:"fair_share"`
	Nodes        []NodeConfig    `yaml:"nodes"`
	// SmartRoute enables task-aware model/parameter routing and per-agent
	// route gates. Both fields must be set for the feature to activate;
	// absent or disabled means the router behaves exactly as before.
	SmartRoute SmartRouteConfig `yaml:"smart_route"`
	// SessionAffinity keeps each conversation on one upstream so the
	// engine's prompt cache covers the earlier turns. The session is the
	// X-Session-Id header, or else a hash of the model and the first system
	// and user message. Nodes are still filtered first (class, PII, health,
	// breaker, tier, model) and the session falls to its next-ranked node
	// when its own is not eligible. Off by default: routing is the existing
	// weighted round-robin.
	SessionAffinity bool `yaml:"session_affinity"`
}

// SmartRouteConfig points the router at a smartroute policy file.
type SmartRouteConfig struct {
	Enabled    bool   `yaml:"enabled"`
	PolicyFile string `yaml:"policy_file"`
}

// FairShareConfig controls per-user rate limiting. When Enabled is
// false (the default), the scheduler is not instantiated and all
// requests pass through to the global semaphore only.
type FairShareConfig struct {
	Enabled            bool          `yaml:"enabled"`
	MaxRequestsPerUser int           `yaml:"max_requests_per_user"`
	Window             DurationValue `yaml:"window"`
	Burst              int           `yaml:"burst"`
}

// Defaults holds global default limits for queue depth, concurrency,
// request timeout, and body size.
type Defaults struct {
	MaxQueueDepth  int           `yaml:"max_queue_depth"`
	MaxConcurrency int           `yaml:"max_concurrency"`
	RequestTimeout DurationValue `yaml:"request_timeout"`
	// KeyCooldown is how long an API key sits out of rotation after a
	// quota signal (429 or a quota_detect_regex body match). Keeps failure
	// isolation at the KEY level: with three paid token plans on one node,
	// one exhausted plan must not keep eating every third request nor trip
	// the whole node's circuit breaker. 0 disables cooling.
	KeyCooldown DurationValue `yaml:"key_cooldown"`
	MaxBodySize int64         `yaml:"max_body_size"`
	// BodyReadTimeout bounds how long the proxy handler waits for the NEXT
	// bytes of a request body before giving up on the read. It is an
	// INACTIVITY bound, refreshed by every read that makes progress -- not a
	// ceiling on how long a legitimate upload may take.
	//
	// It exists because admission happens BEFORE allocation: the queue slot
	// is taken before io.ReadAll and held across it, so a caller that stops
	// sending mid-body occupies a slot for as long as it cares to. With
	// MaxQueueDepth such callers the router answers 429 to everyone else, so
	// an unbounded read turns the memory exhaustion that ordering closed into
	// an availability one. Bounding the read is what makes holding the slot
	// safe, and the two belong together.
	//
	// The bound is on INACTIVITY rather than on total duration because a
	// total cap cannot tell a caller on a slow link from a caller that has
	// stopped, and killing the first would be a new availability bug in place
	// of the old one. Total duration is still bounded -- by MaxBodySize, at
	// whatever rate the caller is actually sustaining -- and the number of
	// such readers is still bounded by MaxQueueDepth.
	//
	// 0 selects DefaultBodyReadTimeout. Negative is a config error: there is
	// deliberately no spelling for "wait forever", because that is the state
	// this key was added to make unreachable. Every config in the tree omits
	// the key, so reading 0 as "unbounded" would leave exactly the
	// deployments this exists for running exactly as they run today.
	BodyReadTimeout DurationValue `yaml:"body_read_timeout"`
	// Circuit tunes the per-upstream circuit breaker fleet-wide. It was
	// previously hardcoded to 5 failures / 30s in main.go; exposing it here
	// lets operators retune the breaker for a single-tier provider (e.g.
	// MiniMax) without a code change. Per-node overrides live on NodeConfig.
	Circuit CircuitConfig `yaml:"circuit"`
}

// CircuitConfig tunes a per-upstream circuit breaker. Threshold is the
// consecutive-failure count that opens the breaker; Cooldown is how long it
// stays open before allowing a half-open probe. Zero values fall back to the
// breaker defaults (5 failures / 30s) so existing configs keep working.
type CircuitConfig struct {
	Threshold int           `yaml:"threshold"`
	Cooldown  DurationValue `yaml:"cooldown"`
}

// Default circuit-breaker tuning, matching the historical hardcoded values so
// behaviour is unchanged when the config omits a circuit block.
const (
	DefaultCircuitThreshold = 5
	DefaultCircuitCooldown  = 30 * time.Second
)

// DefaultBodyReadTimeout is how long the proxy handler waits for the next
// bytes of a request body before releasing the queue slot that read is
// holding and refusing the caller.
//
// 15s is far beyond any round trip a chat-completions body needs on a link
// that is working -- the bound is refreshed on every read that makes
// progress, so it is only ever measured against a gap of total silence -- and
// far below the 120s RequestTimeout default, so a stalled upload is reaped
// long before the requests it is blocking would have given up anyway.
const DefaultBodyReadTimeout = 15 * time.Second

// HealthConfig controls the upstream health-check loop.
type HealthConfig struct {
	Interval           DurationValue `yaml:"interval"`
	Timeout            DurationValue `yaml:"timeout"`
	Path               string        `yaml:"path"`
	UnhealthyThreshold int           `yaml:"unhealthy_threshold"`
	HealthyThreshold   int           `yaml:"healthy_threshold"`
	// LiveProbe bounds the /healthz?live=1 forced-probe path. See
	// LiveProbeConfig.
	LiveProbe LiveProbeConfig `yaml:"live_probe"`
}

// LiveProbeConfig bounds the rate at which anonymous callers can force a
// live sweep of every configured upstream via /healthz?live=1.
//
// Plain /healthz is a liveness check and stays open -- caddy,
// blackbox-exporter, Prometheus and a status page all depend on it, and
// gating it would trade one outage for another. ?live=1 is not that: it
// makes one inbound request fan out to one outbound request PER UPSTREAM,
// which is an amplification lever rather than a liveness check, and it is
// the one part of the endpoint that needs a bound.
//
// Zero values select the health package defaults
// (health.DefaultLiveProbeInterval / DefaultLiveProbeBurst). Negative
// values are a config error: there is no spelling for "unbounded",
// because unbounded is the state this block exists to make unreachable.
type LiveProbeConfig struct {
	// Interval is the refill period of the forced-probe token bucket:
	// one forced sweep is admitted per Interval once the burst is spent.
	Interval DurationValue `yaml:"interval"`
	// Burst is how many forced sweeps an idle router admits back to back
	// before the Interval rate applies.
	Burst int `yaml:"burst"`
}

// DurationValue wraps time.Duration for YAML unmarshalling from a
// string like "30s" or "2m".
type DurationValue struct {
	time.Duration
}

// RequestDefaultsMap is the yaml-decodable form of per-node request-body
// defaults: yaml.v3 cannot decode a scalar into a json.RawMessage byte
// slice, so the map decodes as nodes and each value marshals to JSON once
// here. MergeRequestDefaults keeps consuming map[string]json.RawMessage.
type RequestDefaultsMap map[string]json.RawMessage

// Raw returns the defaults as the merge helper's consumption type.
func (m RequestDefaultsMap) Raw() map[string]json.RawMessage { return m }

// UnmarshalYAML decodes the defaults map value-by-value, converting each
// to its JSON encoding; a YAML scalar true becomes the JSON literal true.
func (m *RequestDefaultsMap) UnmarshalYAML(node *yaml.Node) error {
	*m = RequestDefaultsMap{}
	if node.Kind != yaml.MappingNode {
		return fmt.Errorf("request_defaults must be a mapping, got %v at line %d", node.Kind, node.Line)
	}
	out := make(RequestDefaultsMap, len(node.Content)/2)
	for i := 0; i+1 < len(node.Content); i += 2 {
		key := node.Content[i].Value
		var val any
		if err := node.Content[i+1].Decode(&val); err != nil {
			return fmt.Errorf("request_defaults.%s: %w", key, err)
		}
		enc, err := json.Marshal(val)
		if err != nil {
			return fmt.Errorf("request_defaults.%s: %w", key, err)
		}
		out[key] = enc
	}
	*m = out
	return nil
}

func (d *DurationValue) UnmarshalYAML(node *yaml.Node) error {
	var value string
	if err := node.Decode(&value); err != nil {
		return err
	}
	parsed, err := time.ParseDuration(value)
	if err != nil {
		return err
	}
	d.Duration = parsed
	return nil
}

// NodeConfig describes a single upstream LLM node.
type NodeConfig struct {
	Name    string   `yaml:"name"`
	URL     string   `yaml:"url"`
	Tier    string   `yaml:"tier"`
	Enabled string   `yaml:"enabled"`
	Weight  int      `yaml:"weight"`
	Models  []string `yaml:"models"`
	APIKey  string   `yaml:"api_key"`
	APIKeys []string `yaml:"api_keys"`
	// Workloads restricts which request classes may use this node:
	// "internal", "customer", or both. Empty (or absent) means the node
	// accepts both classes. The token-plan node is configured
	// workloads: [internal] so customer traffic can never reach it.
	Workloads []string `yaml:"workloads"`
	// PIILocal marks a node as allowed to serve requests whose body
	// carries personal information (the PII-local routing rule): the
	// local hardware endpoints. A personal payload is NEVER routed to a
	// node without this mark — the router refuses instead of spilling
	// to a cloud endpoint.
	PIILocal bool `yaml:"pii_local"`
	// Vendor is the canonical upstream type. Empty (or "openai_compat") means the
	// existing LocalOpenAICompatible path; values like "minimax" toggle the
	// vendor-specific URL builder, auth header, and quota classifier.
	//
	// This field is additive and ignored by older router builds, so adding a
	// `vendor:` line to an existing YAML never breaks existing peers.
	Vendor string `yaml:"vendor"`
	// APIKeyEnv, when non-empty, is the env var the router reads at request
	// time to construct the Authorization header for this peer. This avoids
	// embedding raw API keys in the YAML config. The env var should be set
	// via 1Password op-secret or a secrets manager; the router process
	// inherits the env at startup.
	APIKeyEnv string `yaml:"api_key_env"`
	// EnabledVendor (string, not bool, matches the rest of this struct)
	// toggles participation when Vendor is non-empty. Set to "true" to
	// register the vendor peer in the active routing pool; "false" (or
	// omitted) leaves the peer unreachable but parseable.
	EnabledVendor string `yaml:"enabled_vendor"`
	// ModelRewrite maps a requested model name to the name this node's
	// engine actually serves, applied to the request body on forward. Lets
	// a strict engine (vLLM validates --served-model-name) join an alias
	// pool without serving the alias itself: the node lists the alias in
	// `models` so it is selected, and the body is rewritten before the hop.
	// Empty (or absent) forwards the caller's model verbatim, exactly as
	// before — the field is additive and ignored by older router builds.
	ModelRewrite map[string]string `yaml:"model_rewrite"`

	// RequestDefaults carries per-node request-body defaults applied after
	// node selection, only for keys the caller did not set. A node whose
	// engine embeds reasoning in content unless told to split it carries
	// the split flag here once, for every caller. Values are kept
	// byte-exact via a custom unmarshaler (see RequestDefaultsMap).
	RequestDefaults RequestDefaultsMap `yaml:"request_defaults"`
	// QuotaDetectRegex, when non-empty, is the regular expression applied to
	// 4xx/5xx response bodies to flag the response as a quota event. A quota
	// event triggers the route's fallback chain and increments
	// `quota_fallback_total` so an operator can alert on a flat line.
	QuotaDetectRegex string `yaml:"quota_detect_regex"`
	Priority         int    `yaml:"priority"`
	// Circuit optionally overrides the global Defaults.Circuit tuning for this
	// single upstream. Unset (zero) fields inherit the global default.
	Circuit CircuitConfig `yaml:"circuit"`
	// AuthHeader, when non-empty, names the request header the node's
	// api_key is sent in -- verbatim, with no "Bearer " prefix -- instead
	// of the default "Authorization: Bearer <key>". The motivating
	// upstream is a token-gated egress gateway that must NOT receive the
	// credential in Authorization, because gateways with passthrough
	// routes forward Authorization verbatim to the provider behind them.
	//
	// Three admission rules, enforced at load time so a misconfiguration
	// is a boot error rather than silent unauthenticated traffic:
	//   - "Authorization" is refused (that is the default path; spell it
	//     by omitting auth_header);
	//   - the name is restricted to ALPHA / DIGIT / "-";
	//   - a usable key (api_key or api_keys, post env-expansion) must be
	//     configured, otherwise the header would never be sent while the
	//     config reads as though gateway auth were on.
	//
	// When AuthHeader is set the proxy also DELETES any inbound
	// Authorization before dispatch: doUpstream copies caller headers to
	// the upstream request, and the caller's router token must never
	// reach the gateway.
	AuthHeader string `yaml:"auth_header"`
	// HealthCheckDisabled, when true, removes this upstream from the active
	// health-probe loop. It defaults to false (probe enabled).
	//
	// FOOTGUN: disabling the probe is what made the MiniMax-M3 bridge "never
	// recover" — the proxy marks a node unhealthy on a transport error, and
	// ONLY the health loop flips it back. With the probe disabled the node is
	// stuck out of rotation until a process restart, so a single transient
	// blip becomes a permanent outage. Leave this false for any upstream that
	// can self-recover (the circuit breaker already absorbs short error
	// bursts and re-probes the upstream half-open after its cooldown). Only
	// set it true for an upstream that legitimately has no health endpoint
	// AND whose liveness is asserted by other means.
	HealthCheckDisabled bool `yaml:"health_check_disabled"`

	// Tunnel, when set, sends this node's outbound traffic through an
	// SSH local-port forward to a Helixon "tunneld" jump (see `tunnel`
	// package). The zero value means "no tunnel; route directly to
	// URL". Per-node rather than global because most upstreams are
	// served directly from the router host and only sensitive ones
	// (e.g. audit-logged corporate endpoints) need the SSH leg.
	//
	// Operators wire the identity file via a side channel (the
	// ssh-add daemon, or strict mode 0600 on the worker) — we do not
	// embed key material in config so the file can stay
	// operator-readable.
	Tunnel TunnelConfig `yaml:"tunnel"`
}

// TunnelConfig is the YAML subset of tunnel.SSHTunnelConfig. Keeping
// the config surface independent from the runtime type lets the
// tunnel package own its own validation and lets us tighten the
// router's binding without breaking existing YAML.
type TunnelConfig struct {
	// Enabled, when true, routes this node through the tunnel
	// described below. Defaults to false.
	Enabled bool `yaml:"enabled"`
	// Host is the remote jump (e.g. Lightsail host). Required when
	// Enabled is true.
	Host string `yaml:"host"`
	// Port is the remote SSH port. Defaults to 22 when zero.
	Port int `yaml:"port"`
	// User is the SSH login on the jump. Required when Enabled.
	User string `yaml:"user"`
	// IdentityFile is the absolute path of the SSH private key.
	// Required when Enabled.
	IdentityFile string `yaml:"identity_file"`
	// LocalPort is the port tunneld (or another HTTP server) is
	// listening on INSIDE the jump's loopback. Traffic relayed
	// through the SSH -L forward lands here. Required when Enabled
	// and must be 1..65535.
	LocalPort int `yaml:"local_port"`
	// ConnectTimeout is the per-dial SSH timeout. Defaults to 10s.
	ConnectTimeout DurationValue `yaml:"connect_timeout"`
}

// ToRuntime converts the YAML-time config into the package-local
// representation consumed by `tunnel.DialContext`. It returns an
// error if the config is invalid so the router can refuse to start
// with a broken tunnel rather than fail at first request.
func (t TunnelConfig) ToRuntime() (SSHTunnelRuntime, error) {
	if !t.Enabled {
		return SSHTunnelRuntime{}, ErrTunnelDisabled
	}
	if t.Host == "" || t.User == "" || t.IdentityFile == "" {
		return SSHTunnelRuntime{}, errTunnelMissingField{field: "host/user/identity_file"}
	}
	if t.LocalPort <= 0 || t.LocalPort > 65535 {
		return SSHTunnelRuntime{}, errTunnelMissingField{field: "local_port"}
	}
	ct := t.ConnectTimeout.Duration
	if ct == 0 {
		ct = 10 * time.Second
	}
	return SSHTunnelRuntime{
		Host:           t.Host,
		Port:           t.Port,
		User:           t.User,
		IdentityFile:   t.IdentityFile,
		LocalPort:      t.LocalPort,
		ConnectTimeout: ct,
	}, nil
}

// SSHTunnelRuntime is the runtime SSH-tunnel config attached to a
// routed node. It mirrors tunnel.SSHTunnelConfig to keep the config
// package free of an import cycle, then convert() in the router.
type SSHTunnelRuntime struct {
	Host           string
	Port           int
	User           string
	IdentityFile   string
	LocalPort      int
	ConnectTimeout time.Duration
}

// ErrTunnelDisabled signals the caller asked for ToRuntime on a
// disabled TunnelConfig; not a hard error.
var ErrTunnelDisabled = errors.New("tunnel: not enabled")

// errTunnelMissingField is wrapped into a friendly message for the
// operator; we use an unexported type to avoid callers doing
// branchy string matching.
type errTunnelMissingField struct{ field string }

func (e errTunnelMissingField) Error() string { return "tunnel: missing/invalid " + e.field }

// ResolvedCircuit returns the effective breaker threshold and cooldown for
// this node: a positive per-node override wins, otherwise the global default
// (which LoadConfig has already populated). It never returns non-positive
// values, so callers can pass the result straight to the breaker constructor.
func (n NodeConfig) ResolvedCircuit(def Defaults) (threshold int, cooldown time.Duration) {
	threshold = def.Circuit.Threshold
	if n.Circuit.Threshold > 0 {
		threshold = n.Circuit.Threshold
	}
	if threshold <= 0 {
		threshold = DefaultCircuitThreshold
	}
	cooldown = def.Circuit.Cooldown.Duration
	if n.Circuit.Cooldown.Duration > 0 {
		cooldown = n.Circuit.Cooldown.Duration
	}
	if cooldown <= 0 {
		cooldown = DefaultCircuitCooldown
	}
	return threshold, cooldown
}

// ForbiddenUpstreamHostSuffixes is the locked list of hostnames the
// router refuses to route to. Suffix matching is case-insensitive.
var ForbiddenUpstreamHostSuffixes = []string{
	"zende.sk",
	"zendesk.com",
}

// LoadConfig reads the YAML configuration from path, applies
// defaults, expands environment variables, and validates upstream
// URLs. It returns the fully-resolved Config or an error.
func LoadConfig(path string) (Config, error) {
	var cfg Config
	data, err := os.ReadFile(path)
	if err != nil {
		return cfg, err
	}
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return cfg, err
	}
	if cfg.Listen == "" {
		cfg.Listen = ":8080"
	}
	if cfg.MetricsAddr == "" {
		cfg.MetricsAddr = DefaultMetricsAddr
	}
	// Resolve BOTH diagnostic listeners through the same rule, so a
	// host-less spelling binds loopback and an explicit host is honoured
	// verbatim. DebugAddr keeps "" meaning "pprof off".
	cfg.MetricsAddr = DiagnosticListenAddr(cfg.MetricsAddr)
	cfg.DebugAddr = DiagnosticListenAddr(cfg.DebugAddr)
	if cfg.Defaults.MaxQueueDepth <= 0 {
		cfg.Defaults.MaxQueueDepth = 8
	}
	if cfg.Defaults.MaxConcurrency <= 0 {
		cfg.Defaults.MaxConcurrency = 2
	}
	if cfg.Defaults.RequestTimeout.Duration <= 0 {
		cfg.Defaults.RequestTimeout.Duration = 120 * time.Second
	}
	if cfg.Defaults.KeyCooldown.Duration < 0 {
		cfg.Defaults.KeyCooldown.Duration = 0
	} else if cfg.Defaults.KeyCooldown.Duration == 0 {
		cfg.Defaults.KeyCooldown.Duration = 5 * time.Minute
	}
	if cfg.Defaults.MaxBodySize <= 0 {
		cfg.Defaults.MaxBodySize = 1 << 20
	}
	// A STARTUP ERROR and not a clamp, matching connect.max_concurrent and
	// connect.idle_timeout: an operator who wrote a negative here meant
	// something, and every meaning available is one this key exists to refuse.
	// Silently rounding it to the default would serve them a bound they did
	// not ask for under a value that says otherwise.
	if cfg.Defaults.BodyReadTimeout.Duration < 0 {
		return cfg, fmt.Errorf(
			"defaults: body_read_timeout must not be negative (got %v); omit the key or set 0 for the default of %v, and note there is no spelling for \"wait forever\"",
			cfg.Defaults.BodyReadTimeout.Duration, DefaultBodyReadTimeout,
		)
	}
	if cfg.Defaults.BodyReadTimeout.Duration == 0 {
		cfg.Defaults.BodyReadTimeout.Duration = DefaultBodyReadTimeout
	}
	if cfg.Defaults.Circuit.Threshold <= 0 {
		cfg.Defaults.Circuit.Threshold = DefaultCircuitThreshold
	}
	if cfg.Defaults.Circuit.Cooldown.Duration <= 0 {
		cfg.Defaults.Circuit.Cooldown.Duration = DefaultCircuitCooldown
	}
	if cfg.HealthCheck.Interval.Duration <= 0 {
		cfg.HealthCheck.Interval.Duration = 15 * time.Second
	}
	if cfg.HealthCheck.Timeout.Duration <= 0 {
		cfg.HealthCheck.Timeout.Duration = 5 * time.Second
	}
	if cfg.HealthCheck.Path == "" {
		cfg.HealthCheck.Path = "/health"
	}
	if cfg.HealthCheck.UnhealthyThreshold <= 0 {
		cfg.HealthCheck.UnhealthyThreshold = 3
	}
	if cfg.HealthCheck.HealthyThreshold <= 0 {
		cfg.HealthCheck.HealthyThreshold = 1
	}
	// A STARTUP ERROR and not a clamp, for the same reason as
	// body_read_timeout: every meaning a negative could carry here is one
	// this block exists to refuse, and silently rounding it to the default
	// would leave the operator believing in a bound they did not get.
	// Zero is fine and means "the health package default".
	if cfg.HealthCheck.LiveProbe.Interval.Duration < 0 {
		return cfg, fmt.Errorf(
			"health_check.live_probe: interval must not be negative (got %v); omit the key or set 0 for the default of %v, and note there is no spelling for \"unbounded\"",
			cfg.HealthCheck.LiveProbe.Interval.Duration, health.DefaultLiveProbeInterval,
		)
	}
	if cfg.HealthCheck.LiveProbe.Burst < 0 {
		return cfg, fmt.Errorf(
			"health_check.live_probe: burst must not be negative (got %d); omit the key or set 0 for the default of %d, and note there is no spelling for \"unbounded\"",
			cfg.HealthCheck.LiveProbe.Burst, health.DefaultLiveProbeBurst,
		)
	}
	if cfg.FairShare.Enabled {
		if cfg.FairShare.MaxRequestsPerUser <= 0 {
			cfg.FairShare.MaxRequestsPerUser = 10
		}
		if cfg.FairShare.Window.Duration <= 0 {
			cfg.FairShare.Window.Duration = 60 * time.Second
		}
		if cfg.FairShare.Burst <= 0 {
			cfg.FairShare.Burst = 3
		}
	}
	if len(cfg.Nodes) == 0 {
		return cfg, errors.New("config must define at least one node")
	}
	cfg.AuthToken = ExpandEnvValue(cfg.AuthToken)
	for i := range cfg.Nodes {
		cfg.Nodes[i].APIKey = ExpandEnvValue(cfg.Nodes[i].APIKey)
		for j := range cfg.Nodes[i].APIKeys {
			cfg.Nodes[i].APIKeys[j] = ExpandEnvValue(cfg.Nodes[i].APIKeys[j])
		}
		cfg.Nodes[i].Enabled = ExpandEnvValue(cfg.Nodes[i].Enabled)
		if err := ValidateUpstreamURL(cfg.Nodes[i].Name, cfg.Nodes[i].URL); err != nil {
			return cfg, err
		}
		if err := validateAuthHeader(cfg.Nodes[i]); err != nil {
			return cfg, err
		}
		if err := validateWorkloads(cfg.Nodes[i]); err != nil {
			return cfg, err
		}
	}
	return cfg, nil
}

// validateWorkloads rejects unknown workload classes at LOAD time: a typo
// like "internl" would otherwise remove the node from both classes
// silently, and the failure would only surface as missing capacity at
// dispatch.
func validateWorkloads(n NodeConfig) error {
	for _, w := range n.Workloads {
		switch w {
		case "internal", "customer":
		default:
			return fmt.Errorf("node %s: workloads entry %q is not one of internal|customer", n.Name, w)
		}
	}
	return nil
}

// validateAuthHeader enforces the auth_header admission rules described
// on NodeConfig.AuthHeader. It runs AFTER env expansion so an api_key of
// "${UNSET_VAR}" -- which expands to "" -- is caught here rather than
// producing a node that silently sends no credential.
func validateAuthHeader(n NodeConfig) error {
	if n.AuthHeader == "" {
		return nil
	}
	if strings.EqualFold(n.AuthHeader, "Authorization") {
		return fmt.Errorf(
			"node %q: auth_header must not be \"Authorization\" -- that is the default "+
				"Bearer path (omit auth_header for it), and a gateway credential in "+
				"Authorization is forwarded verbatim to the provider by passthrough routes",
			n.Name,
		)
	}
	for i := 0; i < len(n.AuthHeader); i++ {
		c := n.AuthHeader[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-'
		if !ok {
			return fmt.Errorf(
				"node %q: auth_header %q contains %q; header names here are restricted to letters, digits and '-'",
				n.Name, n.AuthHeader, string(c),
			)
		}
	}
	hasKey := n.APIKey != ""
	for _, k := range n.APIKeys {
		if k != "" {
			hasKey = true
		}
	}
	if !hasKey {
		return fmt.Errorf(
			"node %q: auth_header %q is set but no usable api_key/api_keys is configured "+
				"(after env expansion) -- the header would never be sent and every request "+
				"would reach the upstream unauthenticated",
			n.Name, n.AuthHeader,
		)
	}
	return nil
}

// ValidateUpstreamURL parses rawURL and rejects it when the host
// matches a ForbiddenUpstreamHostSuffixes entry.
func ValidateUpstreamURL(nodeName, rawURL string) error {
	if rawURL == "" {
		return nil
	}
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return nil
	}
	host := strings.ToLower(parsed.Hostname())
	if host == "" {
		return nil
	}
	for _, suffix := range ForbiddenUpstreamHostSuffixes {
		if host == suffix || strings.HasSuffix(host, "."+suffix) {
			return fmt.Errorf(
				"node %q: forbidden upstream host %q (matches %q); "+
					"see router.sample.yml — this router is for self-hosted clusters only",
				nodeName, host, suffix,
			)
		}
	}
	return nil
}

// ExpandEnvValue resolves a ${VAR} pattern to the environment value.
// If the string is not wrapped in ${...}, it is returned unchanged.
func ExpandEnvValue(s string) string {
	if !strings.HasPrefix(s, "${") || !strings.HasSuffix(s, "}") {
		return s
	}
	key := s[2 : len(s)-1]
	if v, ok := os.LookupEnv(key); ok {
		return v
	}
	return ""
}
