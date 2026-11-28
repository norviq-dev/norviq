<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- Copyright 2026 Norviq Contributors -->

# Security Model

Norviq's trust boundaries and threat model, stated plainly: what it defends, what trusts what, and
where the honest limits of the current design are.

## What Norviq defends

Norviq is a policy enforcement point (PEP) for LLM agent tool calls: it enforces per-identity
allow/block/escalate/audit decisions on the *inputs* of a tool call (`tool_name` + `tool_params`)
before the tool body runs.

The governing principle is that **a block is something a customer asked for**. Norviq sits in the
request path of production agents, so outside the shipped namespace baseline (below) traffic flows by
default and the policies you author are the defense. A control that drops legitimate traffic nobody
asked it to drop is not a strong security posture — it is an outage wearing a security-shaped
`rule_id`, and it gets removed from the request path, which protects nobody.

**The shipped namespace baseline enforces, from 0.2.6.** It is the one shipped *policy* that blocks on
your behalf before you have written one. (The engine also refuses on its own account, and those are
not policies: the per-identity rate limit, 60 non-read calls a minute by default, returns
`rate_limit_exceeded`; a low-trust agent's would-be allow is escalated; an admin trust freeze blocks;
and an engine error in a namespace with a policy fails closed, below.) Every namespace you list in `policyQuotaNamespaces` gets
the `strict` baseline (`baselineClusterPolicy.enforcementMode: block`), whose 21 controls act at the
severity the preset authors them with — 20 act on a matching call (17 refuse it, `llm06_excessive_agency`
refuses destructive tools and escalates elevated ones, two MCP controls escalate) and
`scope_violation_dangerous_tool` only records. It was switched on with evidence —
`norviq.redteam.precision` over the 51-case benign corpus gives 0 false positives with every control at
`deny` (`helm/norviq/values.yaml`) — and every scope has a way back:
`--set baselineClusterPolicy.enforcementMode=audit` for every namespace, Monitor
(`PUT /api/v1/settings?namespace=<ns>` with `{"enforcement_mode": "audit"}`) for one, and the console's
Baseline controls panel (Off / Monitor / Enforce, `PUT /api/v1/baseline/controls`) for one control.
Each records what it would have refused, except Off, which stops the control evaluating. Saved controls
replace the chart's baseline in their namespace only when `covers()` proves they are this release's
compile of the chart's own preset, so saving the panel drops no chart rule except the heads registered
under a control the operator switched Off — including one added to the chart under that control's id. See [Concepts → Turning the shipped baseline off](concepts.md#turning-the-shipped-baseline-off).
The baseline is not fail-closed: a namespace outside the list has none, the no-policy decision below
ships `allow`, and when the engine is unreachable the sidecar follows `webhook.injection.fallbackMode`,
which also ships `allow`.

The fallback applies to a transport error (a timeout, a refused or reset connection, a DNS failure, a
dropped TLS handshake, a proxy that cannot connect) or a 5xx. A client that can tell the fault is its
own blocks instead, whatever the setting: a token that cannot be a header value, an unusable engine
URL, impossible client settings, a TLS certificate that failed verification, a TLS alert naming this
client's certificate as refused (expired, revoked, unknown CA), an https URL whose server does not
speak TLS, a proxy that refuses the CONNECT with a non-5xx status, an answer that is not a decision,
or any error that is not a transport error (`NRVQ-SDK-1018`, `NRVQ-SDC-3049`).

What remains: with `allow`, a failure that looks like the network failing allows the call whether the
engine is down or this client's own network path is wrong: wrong DNS, a client certificate the server
rejects by dropping the connection or with the generic handshake_failure alert (over TLS 1.3 a refusal
often arrives as a dropped connection), a proxy that cannot reach the engine, a client connection pool
that is full because the workload sent too many concurrent calls. The client cannot tell these from an
outage. Where the workload is not trusted, use `block`.

Within a namespace the customer *has* chosen to enforce, evaluation is **fail-closed**: if OPA errors,
times out, or the caller's SPIFFE identity is malformed, the call is blocked rather than silently
allowed. See [Concepts → Decisions](concepts.md#decisions) for the full list of named fail-closed
paths. Three worth stating explicitly, because each is a place where a naive implementation fails
*open* — and one of them is where the two principles above genuinely conflict:

- **Unknown agent class / no policy loaded** → `block`, `rule_id=no_policy_loaded`
  (`norviq/engine/evaluator.py::_no_policy_decision`), whenever `enforcement_mode=block` **and**
  `no_policy_decision=deny`. `no_policy_decision` ships as **`allow`**: a namespace nobody has written
  a policy for is not governed, so there is no customer decision to enforce and the call proceeds.
  Set it to `deny` for namespaces you have decided to lock down — deny-by-default is then an explicit
  choice rather than the silent consequence of not having configured anything yet.
- **Policy subsystem not yet warm** → `block`, `rule_id=policy_load_pending`, kept as a *distinct* reason
  so a startup race is never silently mistaken for a genuine "this tenant has no policies" state.
- **Any sidecar-side error** → `drop`. An undecodable body, a JSON body that is not an object, or an
  interceptor/identity/validation exception all return `{"action": "drop"}` rather than forwarding
  (`norviq/sidecar/proxy.py`, `norviq/sidecar/http_fallback.py`). Forwarding on the error path would be a
  bypass reachable by sending malformed input, so the error path is the enforcement path.

`enforcement_mode=audit` deliberately inverts the no-policy default to allow — that is shadow mode, and
it is a visibility posture, not an enforcement one. Three `rule_id`s stay hard even in audit mode:
`trust_frozen`, `invalid_spiffe_identity` and, while `monitor_exempt_rate_limit` is on (the default),
`rate_limit_exceeded` (`_posture_exempt_rules` in `norviq/engine/evaluator.py`). So an admin trust freeze
cannot be lifted by flipping a namespace to audit, and a caller whose identity no freeze could reach
(`norviq/engine/identity.py::is_controllable_spiffe_id`) cannot run there either. Engine-health blocks
soften like any other.

**Norviq's PEP is cooperative, not interposing.** This is the single most important scope statement in
this document. The sidecar does not sit in the network path of the tool invocation and does not execute
the tool. The agent's SDK asks the sidecar for a verdict over a Unix domain socket (or the HTTP
fallback), the sidecar answers `{"action": "forward"|"drop"}` (`norviq/sidecar/proxy.py::_process_request`,
`norviq/sidecar/http_fallback.py`), and **the agent process then executes — or declines to execute — the
tool itself**. Norviq *authorizes*; it does not *interpose*. A pod that ignores the SDK, or agent code
that calls a tool without routing it through the interceptor, reaches that tool directly. That is a
runtime bypass, and it is inherent to the cooperative design — not a bug.

Two things bound it, and neither closes it completely:

- **`agentEgressPolicy` (opt-in, default off, `helm/norviq/values.yaml`)** renders a default-deny egress
  NetworkPolicy (or CiliumNetworkPolicy, with FQDN allowlisting) for the agent namespaces: an agent pod
  may egress only to the Norviq API, DNS, and an operator-approved CIDR/FQDN allowlist. This bounds
  bypass at the **network** layer — it does not restore per-call parameter policy, and it **requires a
  NetworkPolicy-enforcing CNI** (Calico/Cilium; kindnet silently ignores NetworkPolicy).

  Measured on **both** engines, with the lockdown active on the agent namespace. A bypassing agent — one
  that ignores the SDK and dials a tool endpoint itself — was dropped on every path tried (external HTTPS
  and HTTP, an in-cluster Service that is not allowlisted, the Postgres port), while DNS and the Norviq
  API stayed reachable and the injected sidecar kept enforcing throughout (dangerous call dropped, benign
  forwarded). Adding a CIDR to `allowedCIDRs` opened exactly that path (HTTP 200) and removing it closed
  it again, with an unlocked namespace as the control. So the bound is real and it does not cost
  enforcement — but note what it *is*: an agent may still freely reach anything on the allowlist without
  a verdict. The allowlist is the blast radius.

  `engine=cilium` is verified on a real Cilium cluster (1.19.6, kube-proxy replacement, DNS proxy on),
  including the two knobs that have no NetworkPolicy equivalent and therefore could only ever be
  exercised here: `allowedFQDNs` admitted a host **by name** while a non-listed host was dropped, and
  `allowedFQDNPatterns` did the same for a wildcard. `embeddedDatastores` was checked by observing the
  Postgres port flip from dropped to connected when it was enabled. Worth knowing about the DNS-proxy
  dependency: `toFQDNs` resolves only names Cilium's proxy has OBSERVED the pod look up, which is why
  the rendered policy always carries the `rules.dns` visibility rule — remove it and every FQDN
  allowlist silently matches nothing.

  One operator caveat, because a NetworkPolicy cannot select what is not a pod: with
  `embeddedDatastores=true` and a datastore **outside** the cluster (managed Postgres/Redis), no
  selector can reach it, so the chart now refuses to render until you put that datastore in
  `allowedCIDRs` (or `allowedFQDNs` under `engine=cilium`) rather than shipping a policy that would
  strand the sidecar.
- **Injection integrity** — the webhook wires the socket and env into app *and* init containers, and
  `webhook.injection.allowPodOptOut=false` removes the per-pod opt-out (see below).

Non-cooperative enforcement (the sidecar executing tools on the agent's behalf) is a roadmap item, not a
property of the current release. Do not describe Norviq as "intercepting" tool calls in the interposition
sense.

Norviq's enforcement point is on tool call **inputs**, not outputs. An allowed call whose tool *body*
returns sensitive data is outside the input-PEP's view — see
[`pep-input-only-scope.md`](engineering/pep-input-only-scope.md) for the documented boundary and the
opt-in output-DLP hook that partially mitigates it. Treat this as an explicit scope statement, not a
gap that was missed: policy coverage of egress/export tools on their *inputs* (blocking the export
call itself, regardless of what the export would have contained) is the primary control.

## Trust boundaries

```
Agent pod                     Sidecar (PEP)              Central API/Engine        OPA (in-pod)
┌────────────────┐            ┌──────────────┐             ┌──────────────────┐          ┌─────────────┐
│ agent code     │  ask ───►  │ norviq-proxy │  HTTPS+JWT  │ /api/v1/evaluate │  HTTP    │ OPA sidecar │
│ (SDK/adapter)  │  ◄─ verdict│ sidecar      │  ─────────► │ engine + trust   │ ───────► │ 127.0.0.1   │
│ EXECUTES the   │  fwd/drop  │ (PEP)        │  svc token  │ calculator       │          │ :8181       │
│ tool itself    │            │              │             │                  │          │ no Service  │
└────────────────┘            └──────────────┘             └──────────────────┘          └─────────────┘
                                     │                              │
                               SPIFFE SVID                   Postgres + Redis
                               (workload identity)           (policies, audit, trust state)
```

Read the first arrow carefully: it is a **question and an answer**, not a data path. The tool call does
not traverse the sidecar.

- **The sidecar (PEP)** — injected into the agent's pod by the mutating webhook, it answers
  forward/drop on the agent's tool calls over a local Unix domain socket; the agent executes the tool
  (see the cooperative-PEP note above). Its credential is the per-workload service token the webhook
  mints at injection (HS256, signed with the API secret), and the API takes the namespace, agent class
  and — in the default `mock` mode — SPIFFE ID from that token's claims; the sidecar resolves a
  SPIRE-issued SVID only in the opt-in `workload-api` mode. Either way it is not a bearer secret the
  agent code controls. In `proxy` mode (the default for *injected* sidecars —
  `webhook.injection.sidecarMode`, `webhook/config.go`) the sidecar holds no policy state itself: it's a
  thin forwarder, so compromising one sidecar exposes only that pod's own traffic, not the policy set.
  Note that the standalone `norviq-engine` Deployment is a different thing and is pinned to
  `NRVQ_SIDECAR_MODE=embedded` in the chart — it evaluates locally against its own OPA sidecar rather
  than forwarding, because nothing mints it an `NRVQ_API_TOKEN` and a thin proxy there would fail closed
  on every call.
- **The injected sidecar's container hardening** — `runAsNonRoot`, `runAsUser: 65534`,
  `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, all capabilities dropped,
  `seccompProfile: RuntimeDefault` (`webhook/injector.go::sidecarSecurityContext`). Because the root
  filesystem is read-only and the internal-mTLS client must materialize its cert/key as files for the
  stdlib TLS loader, the injector also adds a **tmpfs** scratch volume (`emptyDir` with
  `medium: Memory`, 16Mi) mounted at `/tmp`. That volume is mounted into the **sidecar only** — never
  the app container, and deliberately not the shared `norviq-socket` volume the app does mount — so the
  client private key is never readable by the workload and never lands on a real disk. Asserted by
  `webhook/injector_writable_tmp_test.go`, which fails if anyone "fixes" a temp-dir crash by turning
  `readOnlyRootFilesystem` off.
- **Only the sidecar can write the socket directory.** The shared `norviq-socket` volume is mounted
  read-write into the injected sidecar alone; every other container the injector wires (app containers,
  init containers, native init sidecars, the MCP proxy delivery container) gets it `readOnly`.
  Connecting to the unix socket works through a read-only mount; removing the socket or binding another
  in its place through that mount does not. That closes the direct route, not every route. A container
  can still displace the socket when it shares the pod's PID namespace (`shareProcessNamespace: true`)
  and runs as the sidecar's uid, when it can remount (privileged or `CAP_SYS_ADMIN`), or when it shares a
  writable volume that another container mounts above `/var/run/norviq` (at `/var/run`, `/run` or
  `/var`). Every container in the pod belongs to the pod author, as the cooperative-PEP note above says;
  this narrows what a single compromised container can do, it is not a boundary between containers.
  Asserted by `webhook/socket_mount_mode_test.go`.
- **The central API/engine** — validates the caller's service JWT, resolves the caller's
  `(namespace, agent_class, spiffe_id)`, collects candidate policies, computes the trust score
  server-side, and queries OPA. This is where the actual allow/block decision is made — the sidecar
  and the SDK never decide locally.

  **Identity is bound to the credential, not taken from the request body.** All three fields are
  authorization inputs, not labels: `namespace` scopes the tenant, `agent_class` *selects which Rego
  program is enforced*, and `spiffe_id` keys the trust score **and** the `agent_frozen:` kill-switch.
  `/evaluate` therefore pins each of them to the caller (`auth.scoped_namespace` +
  `auth.scoped_identity`): a credential that carries an `agent_class`/`spiffe_id` claim may only ever be
  evaluated as that identity — asserting a sibling class (to run its looser policy) or another SPIFFE id
  (to shed a freeze) is a 403 (`NRVQ-AUTH-14019`). Bindings are issued at provisioning time: the
  admission webhook stamps `agent_class` into each injected sidecar's token from the pod's
  `norviq.io/agent-class` label, and API keys take `agent_class`/`spiffe_id` at creation.

  A credential carrying **no** binding (a sidecar token minted before this shipped, or an operator/CI
  key issued without one) is **rejected by default** — `auth.requireBoundAgentIdentity` ships `true`, and
  every non-admin caller must present a bound credential (403, `NRVQ-AUTH-14020`). Upgrading from 0.1.x
  with sidecars or keys that predate binding: set it `false` for the rollout, re-admit the sidecars (the
  webhook stamps `agent_class` from the pod's `norviq.io/agent-class` label), re-issue workload keys with
  an `agent_class`, then set it back. Admin keeps the cross-identity latitude it already has across
  namespaces (console what-if, red-team simulation).
- **OPA** — evaluates Rego against the input document `_build_input` constructs (see
  [`opa-input-schema.md`](engineering/opa-input-schema.md)). Each deployment runs OPA per-replica (the
  in-pod sidecar model, `NRVQ_OPA_URL` pointing at `localhost:8181`, or a per-process managed server in
  dev/tests) rather than one shared OPA serving the whole fleet, so a compromised OPA instance is
  contained to its own replica.

  **Both OPA sidecars bind loopback only** — `--addr=127.0.0.1:8181` in `api-deployment.yaml` and
  `engine-deployment.yaml` — and **no Service fronts port 8181** in the chart. This matters because
  OPA's admin API is unauthenticated and read-**write**: anything that can reach it can replace the
  policy bundle, i.e. rewrite the decision point. The only consumer is the app in the same pod, over
  `http://localhost:8181`, so a `0.0.0.0` bind bought nothing and exposed the PDP to every other pod in
  the cluster. Two consequences follow, both deliberate:
  - **A compromised co-resident pod is in scope for this threat model.** Norviq does not assume the
    rest of the cluster is trustworthy. Loopback binding is precisely the control for a neighbouring
    workload that can dial arbitrary pod IPs. It does *not* defend against an attacker who already has
    code execution inside the API or engine pod itself — at that point they are on the same loopback.
  - **The OPA containers carry no kubelet probes.** A kubelet probe dials the *pod IP*, so it can never
    reach a loopback-bound listener and would hold the pod `NotReady` forever. OPA health is instead
    asserted by the app's own readiness endpoint, reached over localhost by the actual consumer: the
    engine's `/readyz` calls `opa.health()` and returns 503 when it fails
    (`norviq/sidecar/http_fallback.py`), so a replica that cannot reach its own PDP leaves the Service
    endpoints rather than advertising enforcement it cannot perform. Liveness stays on `/healthz` on
    purpose — an OPA outage should drain the replica, not restart-loop it. Both properties are pinned by
    `tests/helm/test_opa_bind_is_loopback.py` and `tests/helm/test_network_exposure_matrix.py`.

  Every policy pushed to OPA is independently re-checked by the real OPA
  compiler (`opa check`) against a locked-down capabilities file that strips dangerous builtins
  (`http.send`, `opa.runtime`, `net.*`, `io.*`, `rego.parse_module`, `trace`, `print`) — this is
  defense-in-depth *behind* the API-layer reject on forbidden Rego tokens, not the only gate.
- **The database** — Postgres holds policies, audit records, the agent registry, and logout
  revocations; Redis holds short-TTL evaluation cache, trust state, and rate-limit counters. Trust is
  always **recomputed server-side from Redis on every call** — a caller-supplied `trust_score` in the
  request body is explicitly discarded (`payload.model_dump(exclude={"trust_score"})`) so a client can
  never assert its own trustworthiness.
- **SPIFFE identity** — the trust root for *which agent this is*. In `workload-api` mode the sidecar
  fetches a real SVID from the SPIFFE Workload API and fails closed on any socket/SVID error (no
  fallback to an env-var identity). `mock` mode (env-var identity) exists for local dev/tests/attack
  suite and should not be used where identity spoofing across pods is a live threat.
- **Tenant/namespace isolation** — namespace-scoped data (policies, audit, asset graph, agents)
  defaults to `namespace="default"` when a caller omits the parameter (fail-safe: incomplete data, not
  an accidental cross-tenant leak), and a `namespace=all` admin view requires an explicit opt-in gated
  by role. See [`namespace-scoping.md`](engineering/namespace-scoping.md).

### Adversaries in scope

Stated explicitly, because "what we assume is trusted" is the part of a threat model most often left
implicit:

| Adversary | In scope? | Primary control |
|-----------|-----------|-----------------|
| A manipulated / prompt-injected agent making tool calls it shouldn't | **Yes** — the core case | Policy on tool-call inputs + trust escalation |
| A **compromised co-resident pod** dialing other pods' IPs | **Yes** | OPA binds loopback and is fronted by no Service; internal mTLS on the API path |
| An agent workload trying to read the sidecar's mTLS key | **Yes** | tmpfs is mounted into the sidecar only, never the app container or the shared socket volume |
| A container in the pod replacing the sidecar's socket with its own | **Partially** | The socket directory is mounted `readOnly` into every container except the sidecar; a shared PID namespace, a privileged container or a shared volume above `/var/run/norviq` still allows it |
| A pod author self-exempting from injection | **Yes, if you close it** | `webhook.injection.allowPodOptOut=false` (default `true`) + RBAC on pod labels **and on `norviq.io/agent-class`** — see the note below, `allowPodOptOut` alone does not close it |
| An authenticated user reaching another tenant's data | **Yes** | JWT namespace claim binding (`scoped_namespace` / `read_namespace`), per-tenant OPA packages |
| A client asserting its own trust score | **Yes** | `trust_score` stripped from the request and recomputed server-side |
| Agent code that bypasses the SDK entirely | **Partially** | `agentEgressPolicy` bounds it at the network layer; cooperative design cannot fully close it |
| Code execution inside the API or engine pod | **No** | Same loopback as OPA; assume full PDP compromise |
| Cluster-admin compromise | **No** | Explicitly out of scope (see `SECURITY.md`) |
| Malicious tool *output* reaching the LLM | **No, by default** | Input-side policy coverage; opt-in output-DLP hook |

## AuthN/Z

**Token validation** — `norviq/api/auth.py` supports two mutually exclusive paths, each pinned to a
single-algorithm allowlist so an attacker cannot downgrade an OIDC RS256/ES256 token into an
HS256-with-the-public-key forgery (alg-confusion):

- **Legacy HS256** — a shared secret (`api_secret_key` / `NRVQ_API_SECRET_KEY`) signs short-lived
  session tokens for local username/password login. The API refuses to boot with the built-in default
  secret or default admin password when `require_strong_secret` is true (the default) — a forgeable
  default secret would be a fleet-wide trust-root compromise, so this fails closed rather than booting
  insecurely.
- **OIDC RS256/ES256** — validated against the IdP's JWKS by key id; IdP group claims are mapped to a
  Norviq `(role, namespace, cluster)` tuple. An unmapped-but-authenticated user gets the
  least-privilege floor (`viewer`, no namespace, no cluster) rather than falling through to broader
  access, and conflicting group mappings (e.g. two groups claiming different namespaces) fail closed
  rather than picking one silently.

Logged-out tokens are rejected server-side via a revocation check (a signature-valid but logged-out
JWT is dead, not just client-discarded). The revocation is recorded in Postgres (`revoked_tokens`)
as well as Redis, and every API process loads every live row of that table into memory before it
serves a request and keeps all of them (no cap; about 170 bytes per row), so a logout survives Redis
losing its data and an API restart together — Redis is a cache for it, not the record. A logout writes
the serving process's memory and Redis before Postgres, so the other replicas refuse the token at once
even while Postgres is slow or unreachable. The Postgres write waits at most two seconds; one that does
not land stays queued, is retried every ten seconds by that process's background pass, and is reported
at ERROR if the process shuts down first. The request path never reads Postgres for this; see
`norviq/api/session_revocation.py` for what each store being unavailable costs. A token minted with `must_change=True` (the seeded
default admin, or any account after an admin-triggered reset) is locked to only the
change-password/logout/`me` routes until the password is actually changed.

**Role model** — three roles: `admin` (full access), `service` (machine principals only — the webhook
controller syncing CRDs, the fleet relay; least-privilege, cannot self-elevate to a human's
write paths), and `viewer` (read scoped to its own namespace claim, no namespace claim = no data).
There is no separate "policy editor" role today — policy mutation endpoints require `admin` (or
`admin_or_service` for the narrow CRD-sync create/delete paths the controller uses); a human who needs
to edit policies needs the `admin` role.

**Synthetic-traffic tags** — a `framework` in `SYNTHETIC_FRAMEWORKS` (`norviq/api/synthetic.py`, such
as `redteam` or `probe`) tells the engine the call was made up by the product itself, so
it writes no agent registry row, trust, trust breakdown, history, behavioural profile or asset-graph
state for it, counts it in its own rate-limit window instead of the agent's, and real-traffic views
leave its row out. `/evaluate` honours that tag only from an operator credential: role `admin` or
`viewer`, not bound to an agent identity (`auth.may_tag_synthetic`). That covers `norviq redteam run`
and the console graph page's Simulate; the console's Red Team runner evaluates in process and never
reaches the route. From a `service` credential (sidecar, SDK key, controller), or any credential carrying an `agent_class`, `spiffe_id` or
`workload` claim, the call is recorded as real traffic with `framework=""` and the tag is kept on the
audit row as `claimed_framework` (`NRVQ-AUTH-14030`).

**Namespace scoping** — `scoped_namespace`/`read_namespace` in `auth.py` bind every namespace-scoped
request to the caller's JWT/API-key namespace claim: an admin (or a claim of `"*"`) may read/write any
namespace or request `namespace=all`; anyone else is pinned to their own claimed namespace, and a
human with *no* namespace claim gets a 403 rather than defaulting to broad access. `scoped_cluster`
applies the same pattern to the multi-cluster fleet dimension.

## Multi-tenancy

Policies and audit records are namespace-scoped by construction (the loader key is
`{namespace}:{agent_class}`, and audit rows carry the originating namespace). On the OPA side, every
pushed policy gets its **own package** (`norviq.managed.<sanitized-key>`), derived from a hash of the
full `namespace:agent_class` key — this guarantees two tenants' policies can never collide into one
OPA module even if their keys sanitize to similar strings. Cross-namespace reads require an explicit
`namespace=all` request and a role permitted to make it (see AuthN/Z above); the default behavior on
every scoped endpoint is single-tenant.

## Known design decisions / non-goals

These are stated intentionally, as operator responsibilities and threat-model notes — not gaps that
were missed:

- **Content DLP is not the control for arbitrary sensitive data. Destination allowlisting is.** The
  content detectors match KNOWN SHAPES — SSNs, card numbers, vendor credential prefixes — normalised
  and decoded so a spelling cannot evade them. What they cannot do is recognise data that has no
  shape: a canary string, an internal project codename, a proprietary customer identifier, the text of
  an unreleased contract. Those look like ordinary prose, and a detector that fired on them would fire
  on everything.

  The intended control for that data is the DESTINATION, not the payload: `derived.destinations`
  publishes every email, URL and host a call carries, so a policy can say "this agent may email
  acme.com and nothing else" and be right about data it has never seen. Under deny-by-default the
  destination is the whole control — it needs no detector for what is being sent, which is precisely
  the gap a detector list can never close.

  This is an operator responsibility: an allowlist nobody wrote allows everything. `derived` also
  carries `data_classes` (including the advisory `secret_suspected`) and
  `destinations.internal` for the SSRF classes, so a policy can combine "unknown destination" with
  "carrying something sensitive" rather than choosing one.

- **MCP firewall injection wraps stdio servers only.** The `norviq.io/mcp-servers` annotation rewrites
  a container's command to run the server as a child of the MCP proxy, which is the only faithful
  interception point for a process speaking MCP over its own stdin/stdout. An HTTP-transport server
  (FastMCP, streamable-HTTP) speaks over a socket instead: the pod still comes up, but the Service
  targets the raw server, the firewall is not in the MCP data path, and the server does not appear
  under `/api/v1/mcp/servers`. The webhook now logs `NRVQ-WHK-4051` naming the container when it
  detects this, rather than letting an injected-but-ungoverned pod read as governed. Front an HTTP MCP
  server with the `norviq.mcp` HTTP proxy instead.

- **Sidecar injection is opt-out-able by default, in two ways.** Under the shipped default
  `webhook.injection.gateOnlyAgentPods: true`, the webhook's `objectSelector` routes a pod to the
  injector only if it carries `norviq.io/agent-class`; the pod is then injected *unless* it also carries
  `norviq-injection=disabled` or the `norviq.io/skip-injection` annotation. So there are two exits, and
  `allowPodOptOut=false` closes only the second: a pod author who simply OMITS the agent-class label is
  never routed to the webhook at all, and no admission control runs. Closing self-exemption therefore
  needs RBAC on the agent-class label (or an external admission policy requiring it on agent workloads),
  not just `allowPodOptOut=false`.

  The second exit is documented, intentional per-pod flexibility (e.g. exempting an infra pod from a
  labeled namespace) — but it means a workload that can set its own pod annotations/labels before
  admission can opt itself out of enforcement. **Set `webhook.injection.allowPodOptOut=false`** (env
  `NRVQ_ALLOW_POD_OPT_OUT`, default `true` for backward compatibility) to make the injector ignore the
  per-pod opt-out entirely (`webhook/handler.go`). That closes the second exit only; it does **not**
  restore a namespace-uniform guarantee, because a pod omitting `norviq.io/agent-class` never reaches
  the injector. So the enforcement boundary is the **pod** label, not the namespace label: restrict who
  can set `norviq.io/agent-class` and the opt-out label/annotation via RBAC.

  The opt-out never admits a pod that already carries injector plumbing. A routed pod whose spec holds
  any part the injector adds (the sidecar, its volumes or mounts, `NRVQ_SOCKET_PATH`, the
  `norviq.io/injected` annotation, MCP proxy wrapping) is refused with `NRVQ-WHK-4063`, opted out or
  not, and so is one that places its own volume, device or termination message file under a path the
  injector mounts at (`NRVQ-WHK-4034`). The webhook builds that plumbing itself on every CREATE, so
  there is no "already injected" pod to admit unpatched; a spec copied from a running pod has to have
  the injected parts removed before it is created again. An opted-out pod has nothing added beside it,
  so there a container running the sidecar image counts as the injector's sidecar whatever command it
  is given (the image's CMD is the sidecar process).
- **CRD-level policy business rules are enforced by the controller, not at admission.**
  `webhook/controller.go` validates `NrvqPolicy` semantics — cross-namespace targets, `clusterPriority`
  bounds (500-1000, restricted to the admin policy namespace), and Rego content — when it syncs a CRD to
  the central API, and logs+skips a CRD that fails validation. A CRD that fails this check still exists
  in the cluster (`kubectl get nrvqpolicy` shows it) but is never synced to the enforcement engine — so a
  malformed or malicious CRD applied directly via `kubectl` is inert rather than rejected at admission
  time. **There is no ValidatingAdmissionPolicy in this chart.** The only namespace-level guard is an
  opt-in `ResourceQuota` (`helm/norviq/templates/resource-quota.yaml`) that caps
  `count/nrvqpolicies.norviq.io` at 100, and only in the namespaces listed in `policyQuotaNamespaces`.
  That is flood/quota protection, not validation, and it is not admission-time rejection of bad content.
  RBAC on who can create `NrvqPolicy`/`NrvqClass` objects is the operator-side mitigation.
- **`NrvqClass` and `NrvqConfig` are only partially wired to the engine.** The controller syncs
  `NrvqPolicy` objects to the central API and reconciles `.status` on all three kinds, and it reads
  `NrvqConfig.spec.sidecar.image` (rejecting an unauthorized or mutable-tag override). It does **not**
  push `NrvqClass.spec.allowedTools` / `blockedTools` / `maxCallsPerMinute` / `initialTrustScore` /
  `trustThreshold`, nor `NrvqConfig.spec.trust.*`, into the engine — those fields validate against the
  CRD schema and are then inert. Configure enforcement through policies and namespace settings, and see
  [`trust-score-design.md`](trust-score-design.md) for what this means for the `scope_drift` trust
  signal specifically.
- **Single JWT signing secret is the legacy-auth trust root.** In the HS256 login path, one shared
  secret (`api_secret_key`) signs every session token; compromising it lets an attacker forge tokens
  for any role. `require_strong_secret` (default on) refuses to boot on a weak/default secret, but
  operators running OIDC should prefer it over the legacy path where a centralized IdP and per-key
  JWKS validation removes this single-secret exposure.
- **The input-side PEP does not inspect tool outputs by default** (see "What Norviq defends" above) —
  an allowed call's return payload is outside the enforcement point's view unless the opt-in
  output-DLP hook is enabled.
- **`mock` SPIFFE mode trusts environment variables for identity.** It exists for local dev, tests,
  and the attack suite; running it in a multi-tenant cluster where pods can influence their own
  environment removes the identity-spoofing protection that `workload-api` mode provides.

## Supply chain

- **OPA binary** is pinned and checksummed in the build, not pulled loose at runtime.
- **Container images** are scanned by Trivy after they are pushed under their per-commit tag only
  (`build.yml`, on `main` and on a release tag). A new fixable HIGH/CRITICAL finding fails the job
  before the image is signed and before the tag people pull (`-latest`, or `<component>-<version>` on a
  release) is moved to it, so it also stops the cosign signature and SBOM attestation and, on a release,
  the chart and PyPI jobs that depend on it. An image that failed the scan exists in the registry only
  under its per-commit tag. The SAST checks
  (`.github/workflows/security.yml` + `.pre-commit-config.yaml`) run gitleaks, bandit, and semgrep
  diff-aware against every PR — new findings fail the check, never backlogged.
  **eslint-security** (eslint-plugin-security) additionally scans the whole `ui/src` fail-closed — any
  finding fails the check — adding JS/TS-specific security rules (eval, unsafe-regex, child_process,
  bidi-characters, …) on top of semgrep's `ui/src` pass (see
  [`security-baseline.md`](engineering/security-baseline.md) for the full triage rule and the
  whole-repo-scan ratchet plan).
- **No check is required to merge.** Branch protection on `main` requires a pull request but no
  status check and no approving review, so a failing check reports on the PR or commit and stops
  nothing by itself. Making the fail-closed checks required
  is pending, not applied.
- **FOSSA** dependency scanning covers open-source license/security posture (badge on the repo
  README).
- **Third-party GitHub Actions are SHA-pinned**, not tag-pinned, so a compromised upstream tag can't
  silently swap in malicious code in CI — a mutable tag pointing at a security-relevant action is a real
  supply-chain risk (the trivy-action project itself had a compromise). `actions/checkout`,
  `actions/setup-python`, `actions/setup-node`, `docker/*-action`, `aquasecurity/trivy-action`,
  `azure/setup-helm`, `sigstore/cosign-installer`, and `pypa/gh-action-pypi-publish` are all pinned to a
  commit SHA, and so are `actions/upload-artifact`, `bridgecrewio/checkov-action`, and
  `fossas/fossa-action`, which were the last three on a tag. The one `uses:` without a SHA is
  `release.yml` calling the in-repo reusable workflow `./.github/workflows/build.yml`, which has no
  upstream tag to move.

## OpenSSF Best Practices

[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/16675/badge)](https://www.bestpractices.dev/projects/16675)

Norviq meets the OpenSSF Best Practices criteria at the passing level. The entry lists each criterion
with the evidence for it.

## Reporting a vulnerability

Found a security issue? Do not open a public GitHub issue. Norviq's coordinated-disclosure process
lives in `SECURITY.md` at the repo root — follow it to report privately.
