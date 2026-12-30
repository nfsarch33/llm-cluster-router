# llm-cluster-router

An OpenAI-compatible router that spreads LLM traffic across a fleet of local and hosted model servers, with health checks, queueing, fair-share scheduling and circuit breaking.

Point any OpenAI-compatible client at one endpoint. The router picks a healthy upstream, applies per-tenant limits, and keeps a slow or dead node from taking the rest down with it.

## Table of Contents

- [Background](#background)
- [Features](#features)
- [Install](#install)
- [Usage](#usage)
- [Configuration](#configuration)
- [Endpoints](#endpoints)
- [HelixChannel](#helixchannel)
- [Observability](#observability)
- [Development](#development)
- [Security](#security)
- [Contributing](#contributing)
- [License](#license)

## Background

A homelab or small cluster ends up with several inference endpoints: a couple of GPU boxes running llama.cpp or vLLM, an Ollama instance, and one or two hosted APIs for the jobs local hardware cannot handle. Clients should not have to know which is which, and one saturated node should not stall everything else.

`llm-cluster-router` sits in front of them and presents a single OpenAI-compatible API. It tracks upstream health, bounds queue depth and concurrency per node, sheds load when a node degrades, and shares capacity between callers instead of letting one client monopolise a GPU.

## Features

- **OpenAI-compatible surface** — `/v1/chat/completions`, `/v1/models`, `/v1/embeddings`; existing SDKs and tools work unchanged.
- **Health-aware routing** — periodic probes with configurable thresholds; unhealthy nodes leave the pool and rejoin automatically.
- **Bounded concurrency and queueing** — per-node `max_concurrency` and `max_queue_depth`, so a slow upstream applies backpressure instead of exhausting memory. Admission is decided before the request body is allocated, and `defaults.body_read_timeout` bounds that read, so a caller that stops sending mid-upload is answered `408` and gives its queue slot straight back instead of holding it against everybody else.
- **Circuit breaking** — repeated failures trip a breaker with a cooldown, and `/readyz` reflects it.
- **Fair-share scheduling** — optional per-user weighting so one caller cannot starve the others.
- **Tiered routing** — route by an `X-Tier` header to steer heavy jobs at bigger nodes.
- **Smart routing (`smart_route`)** — send `model: "auto"` and a policy file picks the model, tier and sampling parameters per task class (code / long-context / chat). Callers are identified via the `X-Helixon-Agent` header (or User-Agent sniffing) with one boolean per agent to turn its route on or off (`scripts/agent-route.sh <agent> on|off`; a gated-off agent gets `403`). An agent entry may also set `force_class` to pin ALL of that agent's traffic to one class even when its UI insists on its own model ids.
- **Quota-aware key rotation** — a node may carry several `api_keys` (e.g. three paid token plans). A `429` or a body matching `quota_detect_regex` cools only the key that hit the wall (`defaults.key_cooldown`); the node's breaker is scored only when every key is cooling, and each event increments `llm_router_quota_fallback_total` and posts to Slack when `LLM_ROUTER_SLACK_WEBHOOK_URL` is set. See `configs/router.minimax.example.yml` for the reference three-plan setup.
- **Version self-check** — release builds (`make build`) compare themselves against the newest upstream tag at startup and log a warning when outdated. Never blocks; dev builds are exempt.
- **Hot reload** — `SIGHUP` re-reads the config; nodes can be added or drained without dropping traffic.
- **Prometheus metrics and Grafana dashboards** — request rates, latencies, queue depth, breaker state.
- **[HelixChannel](#helixchannel)** — an optional encrypted egress path that keeps provider API keys off client machines and off the wire.

## Install

Prebuilt binaries are published on the [releases page](https://github.com/nfsarch33/llm-cluster-router/releases).

From source (Go 1.25 or newer):

```bash
git clone https://github.com/nfsarch33/llm-cluster-router
cd llm-cluster-router
go build -o llm-router .
```

With a container runtime:

```bash
podman build -t llm-cluster-router:local -f Containerfile .
```

## Usage

```bash
# Start with a config file
./llm-router serve -config router.sample.yml

# Then use it like any OpenAI endpoint
curl http://127.0.0.1:8787/v1/chat/completions \
  -H 'Content-Type: application/json' \
  -d '{"model":"qwen3-27b","messages":[{"role":"user","content":"hello"}]}'
```

Point a client at it by setting the base URL, for example `OPENAI_BASE_URL=http://127.0.0.1:8787/v1`.

Other subcommands:

```bash
./llm-router bench      # load-test the configured nodes
./llm-router probe-gpu  # report GPU capacity discovered on upstream hosts
```

## Configuration

The router reads a YAML file. A minimal example:

```yaml
listen: ":8787"
# Host-less means loopback: ":9091" binds 127.0.0.1:9091, not every
# interface. Spell an explicit host (0.0.0.0, ::, an address) to opt out.
metrics_addr: "127.0.0.1:9091"
log_level: info

defaults:
  max_queue_depth: 8
  max_concurrency: 2
  request_timeout: 120s
  body_read_timeout: 15s   # inactivity bound on reading a request body; 0s or omitted = 15s
  circuit:
    threshold: 5
    cooldown: 30s

nodes:
  - name: gpu-1
    url: http://10.0.0.10:8001
    tier: large
    models: [qwen3-27b]
  - name: ollama
    url: http://10.0.0.11:11434
    tier: small
    models: [qwen3-8b, nomic-embed-text]

health_check:
  interval: 15s
  timeout: 3s
  path: /health
  unhealthy_threshold: 3
  healthy_threshold: 2
  live_probe:            # bounds /healthz?live=1; 0 or omitted = 10s / 3
    interval: 10s
    burst: 3
```

Smart routing and per-agent gates are configured via `smart_route: {enabled, policy_file}` with the policy documented in [`configs/smartroute.example.yml`](configs/smartroute.example.yml). See [`router.sample.yml`](router.sample.yml) for the full annotated schema, including fair-share and per-tenant options. Secrets are referenced as `${ENV_VAR}` and resolved at load time; the router never stores credentials in its own config.

Send `SIGHUP` to reload after an edit:

```bash
kill -HUP "$(pgrep -f 'llm-router serve')"
```

## Endpoints

| Path | Purpose |
|---|---|
| `/v1/chat/completions`, `/v1/models`, `/v1/embeddings` | OpenAI-compatible API |
| `/healthz` (alias `/health`) | Rich per-node health JSON: ok, healthy/total nodes, queue depth, inflight, and a per-node `{name, tier, url, models, healthy, probe_ms}` array. `?live=1` forces a live probe (`&timeout=500ms` optional). |
| `/readyz` | Readiness; fails while every node is unhealthy or breakers are open |
| `/metrics` | Prometheus exposition (on `metrics_addr`, loopback by default) |
| `/debug/pprof/*` | Off unless `debug_addr` is set; loopback by default |

### Diagnostic listeners and the anonymous surface

`/health`, `/healthz` and `/readyz` are anonymous by design -- reverse proxies,
blackbox exporters and status pages poll them without a credential, and gating
them would trade a disclosure risk for a monitoring outage. Bearer auth
(`auth_token`) covers `/v1/*` only.

Two consequences are handled explicitly:

- **`metrics_addr` and `debug_addr` bind loopback when the host is omitted.**
  `":9091"` resolves to `127.0.0.1:9091`; `":6060"` to `127.0.0.1:6060`. Neither
  listener has an auth layer, and pprof serves heap and goroutine dumps plus a
  CPU-profile endpoint that blocks for its whole duration. An explicit host --
  `0.0.0.0:9091`, `[::]:6060`, a specific address -- is honoured verbatim, so the
  wildcard bind remains available as a deliberate choice. pprof stays off
  entirely unless `debug_addr` is set.
- **`?live=1` is rate-limited.** Plain `/healthz` reads a cached flag; `?live=1`
  makes one inbound request fan out to one outbound probe per upstream, which is
  an amplification lever rather than a liveness check. It is bounded by a global
  token bucket (`health_check.live_probe`, default one sweep per 10s with a burst
  of 3). Exceeding the bound does **not** return 429: the response degrades to
  the cached view with `"live_probe": false, "live_probe_throttled": true`, and
  increments `llm_router_health_live_probe_throttled_total`. Plain `/healthz` is
  never throttled and its response is unchanged.

## HelixChannel

HelixChannel is an optional component for a specific problem: getting agent traffic to a provider **without putting provider API keys on every client machine**, and without trusting the network in between.

A gateway runs on a host you control. Clients send requests with a placeholder credential; the gateway swaps in the real key held server-side and forwards to the provider over TLS. Adding, removing or switching off a provider is an edit to the gateway's config file:

```yaml
routes:
  - name: codex
    prefix: /codex/
    upstream: https://api.openai.com
    auth: inject          # server-held key replaces the client's placeholder
    key_file: /run/secrets/openai.key
    enabled: false        # feature flag — flip to true to switch it on
```

Two modes cover the clients you are likely to have:

- **`inject`** — the gateway supplies the credential. Right for API-key providers, and the reason a laptop never needs a copy of the key.
- **`passthrough`** — the caller's own credential is forwarded untouched. Right for clients holding a session token that must terminate at the provider.

For clients that cannot be pointed at a rewritten base URL without losing functionality, the gateway also offers an authenticated, allowlisted **CONNECT tunnel**: it pipes bytes without terminating the inner TLS, so the client's session stays end-to-end encrypted and opaque to every hop, gateway included.

```bash
# Server: one process, all routes
helixchannel gateway --config /etc/helixchannel/gateway.yml

# Client: a loopback proxy the agent points HTTPS_PROXY at
helixchannel proxy --gateway gateway.example.com:8443 --token-file ~/.config/helixchannel/connect.token
```

Guides: **[HelixChannel](docs/helixchannel.md)** · **[Kilo Code setup](docs/kilo-code-setup.md)** · **[Claude Code setup](docs/claude-code-setup.md)**

## Observability

Prometheus metrics are exposed on `metrics_addr`, covering request counts and latency by node and model, queue depth, in-flight requests, breaker state and health transitions. Dashboards live in [`dashboards/`](dashboards/); import the JSON into Grafana and point it at your Prometheus.

## Development

```bash
go test ./...                       # unit tests
go test -race ./...                 # race detector
go test -tags=integration ./...     # integration lane
golangci-lint run                   # lint
```

Integration and end-to-end tests are behind build tags so the default lane stays fast. Tests that need a live upstream skip rather than fail when credentials are absent, so a fresh clone is green without any secrets.

### CI and enforcement

Required status checks on `main` (admins included): `leak-scan`, `gitleaks`, `test`, `security` — a PR cannot merge until all four pass on GitHub-hosted runners. Two E2E lanes run every 6 hours: `live-e2e` (the deployed edge: routing, credential injection, CONNECT boundary) and `local-e2e` (the local serving topology: router health, model health, a real chat round-trip, the agent gate, policy validation), together in `scripts/ci/live-checks.sh e2e`, run from a timer on the machine that serves; the weekly eval is `scripts/ci/live-checks.sh eval`. Until the timer's first green run, the `live-e2e` and `local-e2e` workflows run the same steps. A step that cannot run fails there; it never skips. Mirror CI locally with `make vet test integration lint security`, and `make live-e2e` for the live lane.

Release readiness criteria live in [docs/release-readiness.md](docs/release-readiness.md).

## Security

- Credentials are read from environment variables or files, never from argv, and are not written to logs. Audit records carry request metadata only — no bodies, no headers, no keys.
- Per-agent attribution counters (`hlxn_router_requests_by_agent_total`, `hlxn_router_agent_request_duration_seconds`) label by the caller-supplied `X-Helixon-Agent` identity header only — a bounded, charset-sanitised label; requests without it are absent from these families.
- The HelixChannel gateway replaces (rather than appends to) the caller's `Authorization` header in `inject` mode, so a client cannot reach the upstream as a different account.
- The CONNECT tunnel requires a shared token and an explicit host allowlist; an empty allowlist is rejected at startup rather than becoming an open relay.
- Container images run as a non-root user with a read-only root filesystem and no added capabilities.

To report a vulnerability, open a [security advisory](https://github.com/nfsarch33/llm-cluster-router/security/advisories/new) rather than a public issue.

## Contributing

Issues and pull requests are welcome. Please include tests with behaviour changes, keep `go test ./...` and `golangci-lint run` green, and use [Conventional Commits](https://www.conventionalcommits.org/) for commit subjects.

## License

[MIT](LICENSE) © nfsarch33

## PII-local routing rule

Requests whose body carries personal information (emails, Australian
phone numbers, street addresses, order data, named enquiries, card PANs
and TFNs — `internal/piiroute`) are routed only to nodes marked
`pii_local: true` WHILE THE RULE IS ARMED. Arming is configuration:
`pii_local_rule: auto` (default) arms only when a config marks at least
one node; `enforce` arms always and refuses personal payloads with 503
(`pii_no_local_node`) when no marked node can serve them; `off` keeps
detection observability-only. When armed, a personal payload cannot
reach a node without the mark; when not armed, routing is unchanged —
the rule never silently changes behaviour for configs that have not
opted in. `llm_router_pii_rule_armed` exposes the mode and
`llm_router_pii_local_requests_total{outcome}` counts detections,
unarmed detections (`detected_rule_off` — alert on a sustained rate)
and refusals.

Privacy-notice line (for client-facing material) — worded to what the
code guarantees, no more:

> Where this system's routing constraint is enabled, request content it
> classifies as personal (addresses, contact details, order and payment
> identifiers) is routed only to infrastructure we control; other
> content may be processed by external model providers. Classification
> is pattern-based and not exhaustive. Processing is not exclusively
> Australia-based.

