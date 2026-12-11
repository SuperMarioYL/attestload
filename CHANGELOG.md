# Changelog

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.16.0] - 2026-12-12

A correctness release in code paths no prior release touched: local key-material
lifecycle, legacy pnpm lockfile parsing, CLI flag wiring, and one public
constant. Each defect was reproduced on the shipped v0.15.0 tree and is pinned
by a regression test. No attestation format change — existing attestations
verify unchanged.

### Fixed
- **A corrupt or part-written local signing key can no longer be silently
  replaced.** `loadOrCreateLocalKey` wrapped both key-file reads and their
  parse in one `catch` that minted a fresh keypair and overwrote
  `ed25519.key`/`ed25519.pub`. A truncated PEM, a permissions error, or the
  partial state left by an interrupted two-file write therefore destroyed the
  existing private key and rotated the machine's signing identity with no
  warning — and a mismatched `.key`/`.pub` pair produced attestations that could
  never verify. The private key is now the single source of truth: a pair is
  minted only when neither file exists, an unreadable private key is an error
  that names the file and leaves it untouched, and a missing or stale public key
  is re-derived from the private key without changing the identity.
- **pnpm lockfiles from the 5.x/6.0 era now name real packages in the SBOM.**
  `parsePnpmLock` split package keys at the last `@`, which only understands
  pnpm 9's `<name>@<version>` shape. Legacy keys (`/<name>/<version>`, peers as
  `_<peer>@<ver>`) became fabricated names like `lodash/4.17.21`,
  `@scope/thing/1.2.3` and `react-dom/18.2.0_react` inside the signed
  bill-of-materials. The parser now derives name/version from the key shape
  (verified against a real `lockfileVersion: 5.3` lockfile), so both generations
  are named correctly.
- **`verify --allowlist-file` is honored on its own.** The flag only took effect
  when `--allowlist` was also passed; alone, it silently loaded nothing and the
  artifact was refused with a plain `no-signature` reason, hiding the
  misconfiguration. An explicit `--allowlist-file` now enables the allowlist
  path (and the flag help says so).

### Changed
- **`MANIFEST_FILENAME` names the file the tool actually writes.** The exported
  constant said `attestload.manifest.json`, a path nothing reads or writes,
  while `attest` writes `.attestload/attestation.json`. From the public barrel
  it pointed consumers at a nonexistent artifact. It now carries the real
  relative path, with a regression tying it to `attestationPath()`.

## [0.15.0] - 2026-11-04

A trust-boundary + provenance-truthfulness release. Two security/honesty fixes,
one documented-default fix, and two lockstep/hygiene fixes, each reproduced on
the shipped v0.14.0 tree and pinned by a regression test. No attestation format
change — existing attestations verify unchanged.

### Fixed
- **An artifact can no longer ship the policy that authorizes it.**
  `verify` discovered a default `attestload.policy.json` in the caller's cwd
  with no check that cwd was outside the artifact. Running `verify .` — exactly
  what the generated `guard install` pre-commit hook does from the repo root —
  therefore loaded the artifact's own relaxed policy, so an unsigned skill
  could ship `{"require_signature": false}` and self-authorize (exit 0,
  "allowed"). The new `loadPolicyForArtifact` owns the rule: an explicit
  `--policy`/`policyFile` is always honored, the default search applies only
  when cwd is outside the artifact, and otherwise the strict default policy
  applies. Used by both the CLI and `guardLoad`/`checkLoad`.
- **`provenance.builder_id` now names the signer that actually signed.**
  It was derived from the resolved OIDC token before signing was attempted, so
  when the default Sigstore path degraded to the local ed25519 key the bundle
  still claimed the token's email as its builder — an unauthenticated identity
  stamped onto a locally signed artifact. The body is now assembled per chosen
  mode: the token identity is recorded only when Sigstore actually signed;
  the ed25519 branch always records `local:<user>`.
- **`subject.version` honors its documented `git describe` default.**
  The CLI help and `AttestOptions` both promised `git describe`, but `attest`
  stamped a 12-char commit hash. It now records
  `git describe --tags --always --dirty`, falling back to the commit prefix and
  then `0.0.0` when git is unavailable.

### Changed
- **`package-lock.json` is back in version lockstep.** Both root version fields
  still read `0.13.0` on the v0.14.0 release (`npm ci` stays green because the
  dependency ranges match). The lockfile now carries the release version, the
  CI version-drift guard checks it, and a unit test pins it.
- **`src/types.ts` is plain UTF-8 text again.** The path control-character
  guard held literal 0x00/0x1f/0x7f bytes, so `file` reported `data` and grep
  silently skipped the schema module. The equivalent `\u` escapes are used and
  a regression pins the file's text encoding.

## [0.14.0] - 2026-09-24

A digest-coverage + SBOM-accuracy release. Two correctness fixes, each
reproduced on the shipped v0.13.0 build and pinned by a regression test. No
attestation format change — existing attestations verify unchanged.

### Fixed
- **Nested `.attestload` directories are now covered by the attested digest.**
  The directory walker blanket-skipped any directory *named* `.attestload` at
  any depth, so content under e.g. `scripts/.attestload/` was silently outside
  the signed roll-up: a file planted or tampered there after signing still
  verified VERIFIED. Only the artifact-root `.attestload/` (the bundle's home)
  is environment; nested ones are ordinary content and are attested. The
  directory-level twin of the v0.2.0 file-basename coverage hole.
- **`parseRequirements` no longer mangles PEP 508 direct references and VCS
  URLs into garbage SBOM entries.** `git+https://github.com/...@main` produced
  a package named `git` whose "version" was the URL tail, and
  `pip @ https://...whl` produced version `@` — both cryptographically
  attested. A `name @ specifier` direct reference now keeps its name with an
  empty version and a declaration-addressed digest; a bare URL with no honest
  package name is skipped rather than fabricated.

## [0.13.0] - 2026-09-08

An SBOM-accuracy + version-truthfulness release. Three correctness fixes, each
grounded in the shipped source and pinned by a regression test. No attestation
format change — existing attestations verify unchanged.

### Fixed
- **`parseRequirements` no longer mangles unpinned `requirements.txt`
  dependencies.** The version capture group was mandatory and its character
  class overlapped the name group, so the regex backtracked the greedy name and
  stole its last character as a fake "version" (`requests` → name `request`,
  version `s`). An unpinned requirement now keeps its full name with an empty
  version, consistent with the other lockfile parsers.
- **`parsePnpmLock` strips parenthesized peer-dependency suffixes from
  `pnpm-lock.yaml` package keys.** pnpm v9 appends `(peer@version)` groups to
  a key for packages with resolved peers (e.g. `/foo@1.0.0(bar@2.0.0)`); the
  old `lastIndexOf("@")` found the `@` inside a peer suffix and mangled both
  name and version. Peer-suffixed keys now parse to the bare name + real
  version.
- **`web/site.json` `meta.content_version` is synced to the release and pinned
  in CI.** It shipped `v0.11.0` on a `v0.12.0` release; the new
  `Site content-version drift guard` in `ci.yml` asserts it matches
  `package.json`, the site twin of the `Version-files drift guard`.

## [0.8.0] - 2026-07-23

A trust-model correctness release closing an identity-allowlist bypass on
sigstore attestations and an allowlist error-reporting gap. Two correctness
fixes, each grounded in the shipped source and pinned by a revert-verified
regression test. No attestation format change — existing attestations verify
unchanged.

### Fixed
- **`allowed_identities` can no longer be bypassed via the self-declared
  `cert_identity` on sigstore attestations.** This is the sigstore twin of the
  v0.6.0 ed25519 fix. For sigstore, `boundSignerIdentity` returned the
  self-declared `signature.cert_identity` and `evaluatePolicy` matched
  `allowed_identities` against it — but `cert_identity` lives INSIDE the
  `signature` block, which is STRIPPED from the signed canonical body
  (`verify.ts` canonicalizes the manifest minus its signature; `attest.ts` signs
  exactly that body-without-signature). So `cert_identity` is NOT covered by
  the Sigstore signature: any holder of a valid keyless sigstore attestation
  could rewrite `cert_identity` to a value in a consumer's `allowed_identities`;
  `verifySigstore` still returned true (the bundle validly signs the unchanged
  body) and the forged identity matched → the gate ALLOWED attacker code as a
  trusted signer. The signer identity is now derived from the VERIFIED Sigstore
  bundle's certificate SAN (the OIDC email/URI Fulcio issued the leaf cert for,
  which `@sigstore/verify` already chains against Fulcio's root), surfaced onto
  the `VerifyResult` as `verified_signer_identity` by `verify.ts` (read from
  the `Signer.identity.subjectAlternativeName` that `@sigstore/verify` returns)
  and consumed by `boundSignerIdentity`. Non-breaking for honest attestations:
  the bundle's cert SAN equals the email `cert_identity` was set from at signing
  time, so an allowlist pinning the real identity still passes — only forged
  values are now refused.
- **A schema-malformed allowlist now names the file, not only JSON-syntax
  errors.** `loadAllowlist` wrapped only `SyntaxError` with the target path; a
  `ZodError` thrown by `AllowlistSchema.parse` — valid JSON but a wrong-shape
  entry, e.g. an `artifact_digest` that isn't a sha256 — fell through to a bare
  `throw err` with no filename, and the CLI then labeled it by option name
  (`--allowlist-file`) rather than the actual path. This contradicted the
  v0.7.0 changelog's stated goal and was asymmetric with the sibling policy load
  (`parsePolicyFile` wraps all errors with the filename). Now every non-ENOENT
  error is wrapped with the target path (`allowlist at <path> failed to load:
  <msg>`), mirroring `parsePolicyFile`; a missing file still resolves to an
  empty index. Pinned by both a `checkLoad` rejection and a `verify
  --allowlist` CLI exit that surface the file path.

## [0.7.0] - 2026-07-14

A verify-path robustness and configuration-honesty release. Two correctness
fixes, each grounded in the shipped source and pinned by a regression test. No
attestation format change — existing attestations verify unchanged.

### Fixed
- **`verify` now reports a structured refusal instead of crashing when a
  directory cannot be re-manifested.** The verify-time directory re-walk was not
  guarded, and a file whose name contains a control character (a byte a POSIX
  filename may legally hold) is rejected by the manifest schema. Adding such a
  file to a signed directory after signing therefore made `verify` throw and the
  CLI exit with a generic tool error (`error:`, exit 2) instead of a clean
  **BLOCKED** (exit 1). Such a post-sign addition is now correctly reported as
  `digest-mismatch` (verdict **TAMPERED**) through the normal result path, so the
  gate refuses — never crashes — on a tampered directory.
- **A malformed allowlist file now fails loudly instead of being silently
  ignored.** Both `attestload verify --allowlist` and the `guardLoad`/`checkLoad`
  library path swallowed any error while loading the verified-skill allowlist,
  so a single JSON typo in an allowlist file silently degraded to "no allowlist"
  — a consumer's digest-pinned known-good skill was then refused with a
  misleading "no signature" reason and no hint that the allowlist file was the
  cause. A **missing** allowlist file is still a normal empty index, but a
  **malformed** one now surfaces the parse error (naming the file) with a
  non-zero exit, mirroring how a malformed policy file already behaves.

## [0.6.0] - 2026-07-11

A trust-boundary correctness release closing an identity-allowlist bypass. No
attestation format change.

### Fixed
- **`allowed_identities` can no longer be bypassed via the self-declared
  `cert_identity` on ed25519 attestations.** The ed25519 detached signature
  verifies against a public key *embedded in the bundle*, while `cert_identity`
  sits in the (unsigned) signature block — so any holder of any ed25519 key could
  sign an artifact with their own key and set `cert_identity` to a value listed in
  a consumer's `allowed_identities` to impersonate a trusted signer and pass the
  gate. `evaluatePolicy` now matches `allowed_identities` against the
  cryptographically **bound** signer identity — for ed25519 the verified key's
  SPKI-DER sha256 fingerprint, `ed25519:<hex>` — rather than the self-declared
  string. An unparseable key yields no identity, so the check fails closed.
  (Sigstore identities remain matched on `cert_identity`, which the bundle
  verification cryptographically gates against the OIDC certificate.)

  **Breaking (security hardening, fails closed):** an ed25519 `allowed_identities`
  entry that listed a human `cert_identity` string (e.g. `local:*`) no longer
  matches; pin the key fingerprint instead. When such a config now refuses, the
  block message names the bound identity to pin (`signing identity "ed25519:<hex>"
  is not in allowed_identities`). No artifact that should be refused becomes
  allowed — a previously-allowed (impersonable) config now refuses until it is
  re-pinned. `allowed_identities` is empty by default, so consumers that do not
  enforce an identity allowlist are unaffected.

## [0.5.0] - 2026-07-05

A trust-boundary correctness release. The headline fix closes a
self-authorization hole in the policy-discovery path; two further fixes make a
malformed policy file fail loudly instead of silently degrading, and stop the
README release badge from drifting. No attestation format change — existing
attestations remain valid.

### Fixed

- **Policy files are no longer discovered inside the verified artifact directory.**
  `verify` and `guardLoad` used to probe the *verified* dir for
  `attestload.policy.{json,yaml,yml}`, so a downloaded skill could ship its own
  relaxed policy (`{require_signature: false, require_provenance: false}`) and
  self-authorize: its unsigned manifest made `verify()` return `no-signature`,
  and `evaluatePolicy`'s relaxed branch returned `allowed: true` — exit 0, PASS.
  The artifact defined its own admission rules, inverting the trust boundary the
  whole product is built on. The policy search now defaults to the consumer's
  cwd and NEVER probes the artifact dir; an explicit `--policy <file outside the
  artifact>` still applies. Pinned by new cases in `test/policy.test.ts`.

- **A malformed policy file now fails loudly instead of silently degrading to the
  strict default.** `loadPolicy`'s search loop caught every error from
  `fs.readFile` + `parsePolicy` — not just `ENOENT` — so a typo'd
  `attestload.policy.json` was treated as "not present", and both call sites
  blanket-caught the whole `loadPolicy` call down to `DEFAULT_POLICY`. That
  meant an explicit `--policy ./my-policy.json` with a single syntax typo
  silently refused everything, with no signal that the policy file was the
  cause. The search loop now catches ONLY `ENOENT` (try the next candidate) and
  re-throws parse/schema errors with the offending filename; the call sites no
  longer blanket-catch an explicit `--policy` load, so a malformed or missing
  explicit policy fails the command with a non-zero exit and a message naming
  the file. A malformed default policy in cwd surfaces the same way. Pinned by
  new cases in `test/policy.test.ts`.

- **The README release badge now tracks the real GitHub release tag.** Both
  `README.md` and `README.en.md` carried a hardcoded `release-v0.1.0` shields.io
  static literal, which had drifted across four version bumps while
  `package.json` shipped 0.2.0–0.5.0 — the same truthful-reporting defect the
  0.3.0 CLI version fix addressed. Replaced with a dynamic `github/v/release`
  badge (brand color preserved), and a CI drift guard now fails the build if
  either README regresses to a static `release-vX.Y.Z` badge.

## [0.4.0] - 2026-07-02

A trust-model correctness release. Two fixes close asymmetric-enforcement gaps in the
load-decision path; both are in the same family as the 0.2.0 five-hole hardening. No
attestation format change — existing attestations remain valid.

### Fixed

- **The signature-optional policy path now enforces `require_provenance` symmetrically.**
  `evaluatePolicy`'s relaxed branch — reached when `require_signature: false` and the
  bundle is unsigned-but-digest-verified — returned `allowed` without applying the
  `require_provenance` / `builder_id` guard that the cryptographically-verified path
  always enforces. So a coherent `{require_signature: false, require_provenance: true}`
  policy ("accept digest-pinned unsigned code but still demand a builder identity")
  would load an unsigned, builder-less artifact — the weaker path silently skipping the
  very check the policy asked for. Provenance is now enforced identically on both paths.
  Pinned by new cases in `test/policy.test.ts`.

- **`verify` now enforces file-manifest SBOM completeness in both directions.** For a
  `file-manifest`-source SBOM (defined as one package per file — a total map of the
  artifact), `verify` checked that every *claimed* package matched a recomputed leaf but
  not the reverse: that every attested file is *named by* a package. A manifest whose
  `sbom.packages` covered only a subset of its `files[]` passed the SBOM stage. `verify`
  now also refuses (`sbom-mismatch`) when any attested file is not named by an SBOM
  package, restoring the file-manifest SBOM's completeness invariant. (The roll-up digest
  already pinned the file set, so this closes a correctness gap rather than a live
  tamper bypass.) Pinned by a new case in `test/verify.test.ts`.

## [0.3.0] - 2026-06-30

A correctness-and-coverage release. One fix makes the CLI report its real version,
and one feature completes lockfile-class SBOM coverage with `yarn.lock`. No trust-model
surface changes — existing attestations remain valid.

### Fixed

- **`attestload --version` now reports the real package version.** The CLI hardcoded
  `0.1.0` in `cli.ts`, so `--version` kept printing `0.1.0` even after the package
  shipped `0.2.0`. For a provenance tool whose value is truthful reporting, the bin
  must not lie about its own version. The version is now read from `package.json` at
  startup, and `test/cli.test.ts` asserts the CLI-reported version equals the package
  version so the two can never silently drift again.

### Added

- **`yarn.lock` SBOM derivation.** SBOM lockfile coverage previously handled
  `package-lock.json`, `pnpm-lock.yaml`, and `requirements.txt` but not `yarn.lock`,
  so a yarn-based MCP server silently fell back to a file-manifest SBOM and never named
  its upstream dependencies. `attestload attest` now parses `yarn.lock` — both the
  classic (Yarn v1) block format and the berry (Yarn v2+) YAML format — into a
  `source: "lockfile"` SBOM that names the declared packages. This stays inside the
  already-supported lockfile class: it is a single declared-lockfile parser, not a
  transitive build-graph resolver. Covered by `test/sbom.test.ts`.

## [0.2.0] - 2026-06-23

A security-hardening release. No new feature surface — five load-bearing holes in
the trust model are closed, each with regression coverage that pins the attacker
case to BLOCK. If you generated attestations with 0.1.0, re-run `attestload attest`
after upgrading: the digest now covers more (symlinks, file mode, and files the
old build silently skipped), so old manifests will no longer match.

### Security

- **Stop excluding `attestload.manifest.json` from the attested digest.** The
  manifest walk dropped every file with that basename at any depth, so an
  attacker could plant or modify one anywhere and still verify clean. Removed the
  basename blanket-skip; the real on-disk bundle (`.attestload/attestation.json`)
  is already excluded by the `.attestload` ignored-dir plus the explicit exclude
  option, so nothing legitimate is lost.
- **Domain-separate the Merkle roll-up so paths can't forge collisions.** The
  roll-up hashed `<sha256>  <size>  <path>\n` with two-space field and newline
  record separators; because a POSIX path may contain spaces and newlines, a
  crafted name could shift the field/record boundary and make two distinct file
  sets hash to the same bytes. The roll-up now hashes a canonical JSON array of
  the sorted leaves (every field self-delimiting), and `FileEntry.path` rejects
  control characters outright.
- **Attest symlinks and the executable bit.** The walk recorded only regular
  files and silently skipped symlinks, and entries carried no mode — so a
  malicious `run.sh -> ../../evil` symlink or a post-sign `chmod +x` still passed.
  Symlinks are now their own leaf type (path + digest of the unresolved target),
  and each entry carries its POSIX mode; both feed the roll-up.
- **Remove the dead `no-manifest` cold-start arm and pin allowlist cold-start on
  a real digest.** `evaluatePolicy` treated `no-manifest` as an eligible
  cold-start state, but `verify` never returns a manifest in that case, so the
  arm was dead. The live `no-signature` path trusted a self-declared name in an
  unsigned bundle against a name-only allowlist entry — an unsigned attestation
  claiming `github-mcp` passed. Cold-start now requires the allowlist entry to
  pin a known-good `artifact_digest`; name-only entries are refused.
- **Refuse an empty or emptied artifact.** `rollupDigest([])` collapses to the
  fixed empty-string sha256, and nothing rejected a zero-file manifest — so a dir
  holding only a re-signed bundle plus ignored dirs verified clean while covering
  no content. `attest` now errors on an empty file manifest, and `verify` blocks
  an empty `files[]` / empty roll-up with a new `empty-artifact` reason.

### Tests

- Added `test/manifest.test.ts` and `test/policy.test.ts` regression suites that
  reproduce each attacker scenario above and assert it now BLOCKS (planted
  manifest.json, delimiter-collision path, re-targeted symlink, post-sign chmod,
  empty/emptied dir, unsigned name-only impersonation), plus the positive case
  that a digest-pinned cold-start entry still passes.

## [0.1.0] - 2026-06-19

First public release. The CLI implements the full attest-before-load loop end to
end: sign a Skill / MCP server, verify it, and refuse to load anything that is
unsigned or tampered.

### Added

- **m1 — `attestload attest`**: signs a Skill / MCP-server directory into a
  verifiable `attestload.manifest.json`. The SBOM is derived from a
  content-addressed file manifest (sha256 + size + path of every file) for flat
  Skills, and from the lockfile for lockfile-bearing classes like MCP servers.
  Git provenance (builder, source repo, commit) is captured (SLSA-lite) and the
  manifest is signed keyless via Sigstore, with a local ed25519 signer as the
  offline fallback.
- **m2 — `attestload verify`**: the gate. Recomputes the directory digest,
  re-derives the SBOM, and checks the signature; returns **PASS** (exit 0) with a
  one-line provenance summary for a clean artifact, and **BLOCKED** (exit 1) for
  an unsigned directory or any post-signing tamper (digest mismatch). Covered by
  `test/verify.test.ts`.
- **m3 — `attestload index`**: maintains a local verified-skill allowlist
  (`add` / `remove` / `seed` / `list`) seeded with popular Skills and MCP
  servers to solve cold-start; `verify --allowlist` gates against the known-good
  set offline.
- **`attestload guard install`**: drops a git pre-commit hook that runs `verify`
  before each commit, so unattested code never lands.
- Programmatic API (`import { verify, attest, guardLoad } from "attestload"`) for
  embedding the gate in a coding agent's skill-loading path.

[Unreleased]: https://github.com/SuperMarioYL/attestload/compare/v0.16.0...HEAD
[0.16.0]: https://github.com/SuperMarioYL/attestload/compare/v0.15.0...v0.16.0
[0.15.0]: https://github.com/SuperMarioYL/attestload/compare/v0.14.0...v0.15.0
[0.5.0]: https://github.com/SuperMarioYL/attestload/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/SuperMarioYL/attestload/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/SuperMarioYL/attestload/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/SuperMarioYL/attestload/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/SuperMarioYL/attestload/releases/tag/v0.1.0
