/**
 * SBOM derivation — SPDX-lite.
 *
 * AttestLoad derives a software bill-of-materials from whatever ground truth a
 * directory actually offers, per the schema-verified design:
 *
 *  - **Flat Skill dirs** (the common case — a real Claude skill is `SKILL.md`
 *    plus loose files, no lockfile) get a SBOM derived from the content-
 *    addressed file manifest: one package per file, keyed on the file's own
 *    sha256. There is no dependency graph to resolve, so the bill-of-materials
 *    *is* the file set. This is what makes "no lockfile" a first-class case
 *    rather than a failure.
 *
 *  - **MCP servers / lockfile-bearing dirs** additionally parse their declared
 *    dependencies from a lockfile (`package-lock.json`, `pnpm-lock.yaml`,
 *    `yarn.lock`, or `requirements.txt`) so the SBOM names real upstream
 *    packages, not just the server's own files.
 *
 * Either way the output is the same SPDX-lite {@link Sbom} shape, so verify and
 * policy code never branch on artifact kind — only `sbom.source` records how it
 * was produced.
 *
 * Pure functions over an already-built file manifest + the directory contents;
 * no network, no signing. Unit-testable in isolation.
 */

import { promises as fs } from "node:fs";
import * as path from "node:path";

import { parse as parseYaml } from "yaml";

import { sha256Hex } from "./manifest.js";
import {
  SbomSchema,
  type ArtifactKind,
  type FileEntry,
  type Sbom,
  type SbomPackage,
  type SbomSource,
} from "./types.js";

/** Lockfiles we know how to read, in detection priority order. */
const LOCKFILES = [
  "package-lock.json",
  "pnpm-lock.yaml",
  "yarn.lock",
  "requirements.txt",
] as const;
type LockfileName = (typeof LOCKFILES)[number];

/** Result of probing a directory for the right SBOM strategy. */
export interface SbomStrategy {
  readonly source: SbomSource;
  /** The detected lockfile (relative path), when `source === "lockfile"`. */
  readonly lockfile?: LockfileName;
}

/**
 * Decide how to derive the SBOM for a directory.
 *
 * An MCP server class only forces a lockfile read if a known lockfile actually
 * exists; a Skill always uses the file manifest. If the caller passes
 * `kind: "mcp-server"` but the dir has no lockfile, we fall back to the
 * file-manifest source (an MCP server can still be flat).
 */
export async function detectSbomStrategy(
  dir: string,
  kind: ArtifactKind,
): Promise<SbomStrategy> {
  if (kind === "skill") return { source: "file-manifest" };

  for (const name of LOCKFILES) {
    try {
      const stat = await fs.stat(path.join(dir, name));
      if (stat.isFile()) return { source: "lockfile", lockfile: name };
    } catch {
      // not present; try the next candidate
    }
  }
  return { source: "file-manifest" };
}

/**
 * SBOM for a flat Skill: one package per file in the content-addressed
 * manifest. The package name is the file path, the digest is the file's
 * sha256, version/license are left empty (a loose file has neither).
 */
export function sbomFromFileManifest(files: readonly FileEntry[]): Sbom {
  const packages: SbomPackage[] = files.map((f) => ({
    name: f.path,
    version: "",
    license: "",
    digest: f.sha256,
  }));
  return SbomSchema.parse({
    spdx_lite: true,
    source: "file-manifest",
    packages,
  });
}

/** Parse `package-lock.json` (npm v2/v3 `packages` map, or v1 `dependencies`). */
function parsePackageLock(raw: string): SbomPackage[] {
  const json = JSON.parse(raw) as {
    packages?: Record<string, { version?: string; license?: string; integrity?: string }>;
    dependencies?: Record<string, { version?: string; integrity?: string }>;
  };
  const out: SbomPackage[] = [];

  if (json.packages) {
    for (const [key, meta] of Object.entries(json.packages)) {
      if (key === "") continue; // the root project itself
      // npm v3 nests transitive dependencies under
      // `node_modules/<parent>/node_modules/<child>`; take the segment after the
      // LAST `node_modules/` so the SBOM names the bare child package, not the
      // path-qualified `lodash/node_modules/foo`.
      const name = key.includes("node_modules/")
        ? key.slice(key.lastIndexOf("node_modules/") + "node_modules/".length)
        : key;
      out.push({
        name,
        version: meta.version ?? "",
        license: meta.license ?? "",
        digest: integrityToDigest(meta.integrity),
      });
    }
  } else if (json.dependencies) {
    for (const [name, meta] of Object.entries(json.dependencies)) {
      out.push({
        name,
        version: meta.version ?? "",
        license: "",
        digest: integrityToDigest(meta.integrity),
      });
    }
  }
  return out;
}

/**
 * Split a pnpm `packages:` key into its package name and version.
 *
 * Two shapes are in the wild, and the KEY SHAPE (not `lockfileVersion`) decides
 * which one it is:
 *  - **legacy** (lockfileVersion 5.x/6.0, pnpm 5-8) — `/<name>/<version>`, e.g.
 *    `/lodash/4.17.21` or `/@scope/name/1.2.3`, with peers appended after the
 *    version as `_<peer>@<ver>` (`/@algolia/x/1.5.0_algoliasearch@4.11.0`).
 *  - **modern** (lockfileVersion 9, pnpm 9) — `<name>@<version>`, e.g.
 *    `lodash@4.17.21` or `@scope/name@1.2.3`, with peers in `(...)` groups.
 *
 * The separator is whichever of `/` or `@` comes first after the package name
 * (a leading `@scope/` belongs to the name). Splitting on the LAST `@` — what
 * this used to do — turns every legacy key into a fabricated name like
 * `lodash/4.17.21`, which then travels into the signed SBOM.
 */
function pnpmKeyToNameVersion(key: string): { name: string; version: string } {
  const trimmed = (key.startsWith("/") ? key.slice(1) : key).replace(
    /(\([^)]*\))+$/,
    "",
  );
  const afterScope = trimmed.startsWith("@") ? trimmed.indexOf("/") + 1 : 0;
  const at = trimmed.indexOf("@", afterScope);
  const slash = trimmed.indexOf("/", afterScope);
  const legacy = slash !== -1 && (at === -1 || slash < at);
  const sep = legacy ? slash : at;
  if (sep <= 0) return { name: trimmed, version: "" };
  const name = trimmed.slice(0, sep);
  // The version runs until a peer suffix: `_<peer>@<ver>` (legacy) or `(peer...)`
  // (modern, already stripped above).
  const version = trimmed.slice(sep + 1).split("_")[0]?.split("(")[0] ?? "";
  return { name, version };
}

/** Parse a `pnpm-lock.yaml` packages section into SBOM entries. */
function parsePnpmLock(raw: string): SbomPackage[] {
  const doc = parseYaml(raw) as {
    packages?: Record<string, { resolution?: { integrity?: string } }>;
  };
  const out: SbomPackage[] = [];
  if (!doc.packages) return out;

  for (const [key, meta] of Object.entries(doc.packages)) {
    const { name, version } = pnpmKeyToNameVersion(key);
    out.push({
      name,
      version,
      license: "",
      digest: integrityToDigest(meta.resolution?.integrity),
    });
  }
  return out;
}

/**
 * Extract the package name from a yarn.lock descriptor like
 * `"@babel/code-frame@^7.0.0"` or `lodash@^4.17.21`. The version range is
 * everything after the LAST `@` that is not the leading scope `@`, so scoped
 * names (`@scope/pkg`) survive intact.
 */
function yarnDescriptorName(descriptor: string): string {
  let d = descriptor.trim().replace(/^"|"$/g, "");
  // Berry descriptors can carry a protocol: `lodash@npm:^4.17.21` → drop `npm:`.
  const scoped = d.startsWith("@");
  const at = d.lastIndexOf("@");
  if (at > (scoped ? 0 : -1)) {
    d = d.slice(0, at);
  }
  return d;
}

/**
 * Parse a `yarn.lock`. Handles BOTH formats under the same filename:
 *  - **classic (Yarn v1)** — a custom block format: one or more comma-separated
 *    quoted descriptors ending in `:`, followed by indented `version`,
 *    `resolved`, `integrity` lines.
 *  - **berry (Yarn v2+/v3/v4)** — valid YAML keyed by descriptor, each entry a
 *    map with `version` + `resolution` + `checksum`.
 *
 * We try YAML first (berry) and fall back to the line parser (classic) when the
 * content is the v1 block format (which is not valid YAML). One SBOM package per
 * resolved name@version; the digest addresses the integrity/checksum string (or
 * the name@version declaration when none is present), mirroring the other
 * lockfile parsers.
 */
function parseYarnLock(raw: string): SbomPackage[] {
  // --- berry (YAML) path -------------------------------------------------
  // Berry locks start with a `__metadata:` block and are valid YAML. Classic
  // v1 locks are NOT valid YAML (bare `key:` blocks with unquoted multi-key
  // headers), so a successful parse into an object of entry-maps means berry.
  if (/^__metadata:/m.test(raw)) {
    try {
      const doc = parseYaml(raw) as Record<
        string,
        { version?: string; resolution?: string; checksum?: string } | unknown
      >;
      const out: SbomPackage[] = [];
      const seen = new Set<string>();
      for (const [descriptor, metaRaw] of Object.entries(doc ?? {})) {
        if (descriptor === "__metadata") continue;
        const meta = metaRaw as { version?: string; resolution?: string; checksum?: string };
        if (!meta || typeof meta !== "object") continue;
        // A descriptor key may be a comma-joined list of ranges.
        const first = descriptor.split(",")[0] ?? descriptor;
        const name = yarnDescriptorName(first);
        const version = meta.version ?? "";
        const dedupeKey = `${name}@${version}`;
        if (seen.has(dedupeKey)) continue;
        seen.add(dedupeKey);
        out.push({
          name,
          version,
          license: "",
          digest: integrityToDigest(meta.checksum ?? meta.resolution ?? `${name}@${version}`),
        });
      }
      if (out.length > 0) return out;
      // fall through to classic if YAML produced nothing usable
    } catch {
      // not berry-YAML after all; fall through to the classic parser
    }
  }

  // --- classic (Yarn v1) path -------------------------------------------
  const out: SbomPackage[] = [];
  const seen = new Set<string>();
  const lines = raw.split(/\r?\n/);
  let pendingNames: string[] = [];
  let version = "";
  let integrity = "";

  const flush = () => {
    if (pendingNames.length > 0 && version) {
      const name = pendingNames[0];
      if (name) {
        const dedupeKey = `${name}@${version}`;
        if (!seen.has(dedupeKey)) {
          seen.add(dedupeKey);
          out.push({
            name,
            version,
            license: "",
            digest: integrityToDigest(integrity || `${name}@${version}`),
          });
        }
      }
    }
    pendingNames = [];
    version = "";
    integrity = "";
  };

  for (const line of lines) {
    if (!line.trim() || line.trim().startsWith("#")) continue;
    // A header line is unindented and ends with ":".
    if (!/^\s/.test(line) && line.trimEnd().endsWith(":")) {
      flush();
      const header = line.trimEnd().replace(/:$/, "");
      pendingNames = header.split(",").map((d) => yarnDescriptorName(d));
      continue;
    }
    const vMatch = /^\s+version:?\s+"?([^"\s]+)"?/.exec(line);
    if (vMatch && vMatch[1]) {
      version = vMatch[1];
      continue;
    }
    const iMatch = /^\s+integrity\s+"?([^"\s]+)"?/.exec(line);
    if (iMatch && iMatch[1]) {
      integrity = iMatch[1];
      continue;
    }
  }
  flush();
  return out;
}

/** Parse a pip `requirements.txt` (best-effort: `name==version` lines). */
function parseRequirements(raw: string): SbomPackage[] {
  const out: SbomPackage[] = [];
  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#") || trimmed.startsWith("-")) continue;
    // PEP 508: a requirement is `name[extras] <op> version[, <op> version]... [; markers]`.
    // Strip environment markers (`; ...`) first, then consume optional `[extras]`
    // between the name and the operator, and stop the version at a comma so a
    // compound specifier (`>=3.2,<4.0`) yields the first pinned version, not the
    // whole `3.2,<4.0` string. Without this, `requests[security]==2.31.0` leaked
    // `[security]==2.31.0` into the version field — an inaccurate bill-of-materials.
    // The version group is OPTIONAL: an UNPINNED requirement (`requests` with no
    // operator) must still yield the full name with an empty version. When it was
    // mandatory, its character class ([^,;#\s]+) overlapped the name class
    // ([A-Za-z0-9._-]+), forcing the regex to backtrack the greedy name and steal
    // its last char as a fake "version" (`requests` -> name "request" version "s").
    const noMarkers = (trimmed.split(";")[0] ?? "").trim();
    // PEP 508 direct references / VCS requirements (`pip @ https://...whl`,
    // `git+https://github.com/...@main`). The generic regex below would turn
    // these into garbage — a bare URL line's first token ("git") became a
    // package name with the URL tail as its "version", and a direct
    // reference's "@" leaked into the version field — and that garbage is
    // cryptographically attested. When a URL is present: a `name @ specifier`
    // shape keeps the dependency NAMED with an empty version and a
    // declaration-addressed digest (the pattern parseYarnLock uses for
    // integrity-less entries); a line with no honest package name (bare VCS
    // URL) is skipped rather than fabricating a package.
    if (noMarkers.includes("://")) {
      const direct = /^([A-Za-z0-9._-]+)\s*@\s*(\S.*)$/.exec(noMarkers);
      const name = direct?.[1];
      const specifier = direct?.[2];
      if (name && specifier) {
        out.push({
          name,
          version: "",
          license: "",
          digest: sha256Hex(specifier),
        });
      }
      continue;
    }
    const m = /^([A-Za-z0-9._-]+)(\[[^\]]*\])?\s*([=<>!~]=?)?\s*([^,;#\s]+)?/.exec(noMarkers);
    if (!m || !m[1]) continue;
    out.push({
      name: m[1],
      version: m[4] ?? "",
      license: "",
      // requirements.txt carries no content digest; address the declaration.
      digest: sha256Hex(`${m[1]}@${m[4] ?? ""}`),
    });
  }
  return out;
}

/**
 * Convert an npm/SRI `integrity` string ("sha512-...base64...") into the
 * lowercase-hex sha256 our schema accepts. SRI uses base64 (and often sha512),
 * which our {@link Sha256Schema} cannot store directly, so we re-hash the SRI
 * string itself to a stable sha256 surrogate digest. The point is a stable,
 * tamper-evident handle per resolved package, not re-deriving the tarball hash.
 */
function integrityToDigest(integrity: string | undefined): string {
  return sha256Hex(integrity && integrity.length > 0 ? integrity : "");
}

/**
 * Derive a lockfile-based SBOM. The lockfile's own declared deps become the
 * SBOM packages; the artifact's files are still covered by the file manifest in
 * the manifest's `files[]`, but the *named* dependencies come from here.
 */
export async function sbomFromLockfile(
  dir: string,
  lockfile: LockfileName,
): Promise<Sbom> {
  const raw = await fs.readFile(path.join(dir, lockfile), "utf8");
  let packages: SbomPackage[];
  switch (lockfile) {
    case "package-lock.json":
      packages = parsePackageLock(raw);
      break;
    case "pnpm-lock.yaml":
      packages = parsePnpmLock(raw);
      break;
    case "yarn.lock":
      packages = parseYarnLock(raw);
      break;
    case "requirements.txt":
      packages = parseRequirements(raw);
      break;
  }
  packages.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
  return SbomSchema.parse({
    spdx_lite: true,
    source: "lockfile",
    packages,
  });
}

/**
 * Top-level SBOM derivation: probe the directory, then derive from the file
 * manifest (Skill) or the lockfile (MCP server). The `files` manifest is always
 * supplied by the caller (it is needed for the directory digest regardless), so
 * the file-manifest path is free.
 */
export async function deriveSbom(
  dir: string,
  kind: ArtifactKind,
  files: readonly FileEntry[],
): Promise<{ sbom: Sbom; strategy: SbomStrategy }> {
  const strategy = await detectSbomStrategy(dir, kind);
  if (strategy.source === "lockfile" && strategy.lockfile) {
    const sbom = await sbomFromLockfile(dir, strategy.lockfile);
    return { sbom, strategy };
  }
  return { sbom: sbomFromFileManifest(files), strategy };
}
