# Roadmap

_Last updated 2026-11-28._

What is next, at the granularity the project can actually commit to. Near-term items are tracked in
issues or in `docs/design/BACKLOG.md`, where each carries its verification status — a roadmap item
that does not reproduce is refuted, not deferred. This is not a promise of dates; there is one
maintainer.

## Recent releases

0.2.6 (2026-11-05), 0.2.7 (2026-11-11) and 0.2.8 (2026-11-12) have shipped; see
[CHANGELOG.md](CHANGELOG.md). They include security fixes. Published advisories are listed under
[Security advisories](https://github.com/norviq-dev/norviq/security/advisories).

## Near term

- **Required-review gate on `main`**, the day a second maintainer exists — see `GOVERNANCE.md`.
- **Opt-in telemetry** — version and cluster count only, default-off, documented. "Clusters actually
  running Norviq" is the metric that matters and is currently unmeasurable. Design first; not built.

## Security lane

A dependency chain, in order:

1. [#4](https://github.com/norviq-dev/norviq/issues/4) — policy/rego content propagation to running
   clusters (the re-seed path; closes the F-02 homoglyph gap on AKS).
2. [#79](https://github.com/norviq-dev/norviq/issues/79) — repo rego has no propagation path to a
   manually seeded policy; the real remainder of #4.
3. [#80](https://github.com/norviq-dev/norviq/issues/80) — close the attested-namespace residual in
   workload-api mode via the internal mTLS peer certificate.

## Longer

- **CNCF Sandbox.** Norviq intends to apply once the repository is six months old (created
  2026-05-28). Governance files, prose-parity tests, lint and audit gates that can fail, and a
  licensing inventory are what make an application creditable. They do not make one eligible sooner.
- **OpenSSF Best Practices badge.** Passing since 2026-11-14
  ([project 16675](https://www.bestpractices.dev/projects/16675)).
- **A security self-assessment** against the CNCF TAG Security abbreviated template, written from
  the code at the moment of writing and published in the repo regardless of what any foundation does
  with it.

## Not planned

- Rewriting git history to add DCO sign-off to existing commits. Over 700 commits, the release tags
  and published references cite current SHAs; the DCO applies from the day the DCO check is enabled.
