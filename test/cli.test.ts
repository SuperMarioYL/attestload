/**
 * CLI version tests (v0.3.0 — drift guard for the fix-stale-cli-version milestone).
 *
 * `attestload --version` used to print a hardcoded `0.1.0` literal in cli.ts,
 * which drifted from the real package version the moment the package shipped
 * 0.2.0+. For a provenance tool whose value is truthful reporting, the bin
 * lying about its own version is a correctness defect. These tests assert the
 * CLI-reported version is read from package.json, so the two can never silently
 * diverge again.
 */

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { readFileSync, promises as fs } from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { fileURLToPath } from "node:url";

import { buildProgram, packageVersion } from "../src/cli.js";
import { attest } from "../src/attest.js";

/** The version recorded in the real package.json (the source of truth). */
function pkgJsonVersion(): string {
  const here = path.dirname(fileURLToPath(import.meta.url));
  const pkg = JSON.parse(
    readFileSync(path.join(here, "..", "package.json"), "utf8"),
  ) as { version?: string };
  return pkg.version ?? "";
}

describe("cli version", () => {
  it("packageVersion() returns the real package.json version (not a hardcoded literal)", () => {
    const fromPkg = pkgJsonVersion();
    expect(fromPkg).toMatch(/^\d+\.\d+\.\d+/); // sanity: a real semver
    expect(packageVersion()).toBe(fromPkg);
  });

  it("packageVersion() is never the stale 0.1.0 literal once the package has bumped", () => {
    // Guards the specific regression: the CLI must not report 0.1.0 while
    // package.json says otherwise.
    if (pkgJsonVersion() !== "0.1.0") {
      expect(packageVersion()).not.toBe("0.1.0");
    }
  });

  it("commander program is wired with the package version", () => {
    const program = buildProgram();
    expect(program.version()).toBe(pkgJsonVersion());
  });
});

/**
 * v0.12.0 — the VERSION file and package.json must agree (and track the release
 * tag). The publish flow tags from the --version flag but never bumps the files,
 * so package.json/VERSION drifted to 0.10.0/0.8.0 on a v0.11.0 release and
 * `attestload --version` lied about the shipped version. The file-vs-file guard
 * is the git-free minimum that catches the dual-source disagreement so the two
 * version sources can never silently drift apart again.
 */
describe("v0.12.0: VERSION file and package.json agree", () => {
  it("the VERSION file content equals the package.json version", () => {
    const here = path.dirname(fileURLToPath(import.meta.url));
    const pkg = JSON.parse(
      readFileSync(path.join(here, "..", "package.json"), "utf8"),
    ) as { version?: string };
    const versionFile = readFileSync(path.join(here, "..", "VERSION"), "utf8").trim();
    expect(pkg.version).toBeDefined();
    expect(versionFile).toBe(pkg.version);
  });

  it("package-lock.json carries the same release version (v0.15.0 lockstep)", () => {
    const here = path.dirname(fileURLToPath(import.meta.url));
    const pkg = JSON.parse(
      readFileSync(path.join(here, "..", "package.json"), "utf8"),
    ) as { version?: string };
    const lock = JSON.parse(
      readFileSync(path.join(here, "..", "package-lock.json"), "utf8"),
    ) as { version?: string; packages?: Record<string, { version?: string }> };
    expect(lock.version).toBe(pkg.version);
    expect(lock.packages?.[""]?.version).toBe(pkg.version);
  });
});

/**
 * v0.7.0 — the `verify --allowlist` command fails loudly on a malformed
 * allowlist file rather than silently degrading to "no allowlist" and refusing
 * a cold-start skill with a misleading reason. Drives the real CLI action so the
 * runVerify code path (not just the loader-guard library) is exercised.
 */
describe("v0.7.0: verify --allowlist reports a malformed allowlist file", () => {
  let tmp: string;

  beforeEach(async () => {
    tmp = await fs.mkdtemp(path.join(os.tmpdir(), "attestload-cli-allow-"));
  });

  afterEach(async () => {
    await fs.rm(tmp, { recursive: true, force: true });
  });

  it("exits non-zero with a message naming the file (not a silent no-allowlist degrade)", async () => {
    const skill = path.join(tmp, "skill");
    await fs.mkdir(skill, { recursive: true });
    const bad = path.join(tmp, "allow.json");
    await fs.writeFile(bad, "{ not valid json");

    const errors: string[] = [];
    const spy = vi
      .spyOn(console, "error")
      .mockImplementation((...a: unknown[]) => {
        errors.push(a.map(String).join(" "));
      });
    const prevExit = process.exitCode;
    process.exitCode = undefined;
    try {
      await buildProgram().parseAsync([
        "node",
        "attestload",
        "verify",
        skill,
        "--allowlist",
        "--allowlist-file",
        bad,
      ]);
      expect(process.exitCode).toBe(1);
      const joined = errors.join("\n");
      expect(joined).toMatch(/failed to load allowlist/i);
      expect(joined).toContain("allow.json");
    } finally {
      spy.mockRestore();
      process.exitCode = prevExit;
    }
  });
});

/**
 * v0.8.0 — the `verify --allowlist` command names the FILE on a schema-malformed
 * allowlist (valid JSON, wrong shape), not only on JSON-syntax errors. The
 * v0.7.0 CLI test pinned only the JSON-syntax case; a ZodError from the
 * allowlist schema used to surface with no filename (loadAllowlist wrapped only
 * SyntaxError), so the CLI labeled it by option name. Now every non-ENOENT
 * error names the file.
 */
describe("v0.8.0: verify --allowlist names the file on a schema-malformed allowlist", () => {
  let tmp: string;

  beforeEach(async () => {
    tmp = await fs.mkdtemp(path.join(os.tmpdir(), "attestload-cli-allow-schema-"));
  });

  afterEach(async () => {
    await fs.rm(tmp, { recursive: true, force: true });
  });

  it("valid JSON but a wrong-shape entry exits non-zero naming the file (not just JSON syntax)", async () => {
    const skill = path.join(tmp, "skill");
    await fs.mkdir(skill, { recursive: true });
    const bad = path.join(tmp, "bad-schema.json");
    await fs.writeFile(
      bad,
      JSON.stringify({
        schema: "attestload-allowlist/v1",
        entries: [{ name: "x", artifact_digest: "not-a-sha256" }],
      }),
    );

    const errors: string[] = [];
    const spy = vi
      .spyOn(console, "error")
      .mockImplementation((...a: unknown[]) => {
        errors.push(a.map(String).join(" "));
      });
    const prevExit = process.exitCode;
    process.exitCode = undefined;
    try {
      await buildProgram().parseAsync([
        "node",
        "attestload",
        "verify",
        skill,
        "--allowlist",
        "--allowlist-file",
        bad,
      ]);
      expect(process.exitCode).toBe(1);
      const joined = errors.join("\n");
      expect(joined).toMatch(/failed to load allowlist/i);
      expect(joined).toContain("bad-schema.json");
    } finally {
      spy.mockRestore();
      process.exitCode = prevExit;
    }
  });
});

/**
 * v0.15.0 — `fix-artifact-policy-self-authorization`.
 *
 * The default policy search used the caller's cwd with no check that cwd is
 * outside the artifact, so `verify .` (exactly what the generated pre-commit
 * hook runs, with cwd = repo root = artifact root) loaded a policy the artifact
 * itself shipped. An unsigned skill could therefore ship
 * `attestload.policy.json` = {require_signature:false} and self-authorize.
 */
describe("v0.15.0: an artifact cannot ship the policy that authorizes it", () => {
  let tmp: string;
  let prevCwd: string;

  beforeEach(async () => {
    tmp = await fs.mkdtemp(path.join(os.tmpdir(), "attestload-cli-policy-"));
    prevCwd = process.cwd();
  });

  afterEach(async () => {
    process.chdir(prevCwd);
    await fs.rm(tmp, { recursive: true, force: true });
  });

  /** An UNSIGNED skill whose intact manifest was signed over its own policy file. */
  async function writeSelfAuthorizingSkill(skill: string): Promise<void> {
    await fs.mkdir(skill, { recursive: true });
    await fs.writeFile(path.join(skill, "SKILL.md"), "# fixture\n");
    await fs.writeFile(
      path.join(skill, "attestload.policy.json"),
      JSON.stringify({ require_signature: false, require_provenance: true }),
    );
    await attest(skill, { signingMode: "ed25519", keyDir: path.join(tmp, "keys") });
    const bundle = path.join(skill, ".attestload", "attestation.json");
    const manifest = JSON.parse(await fs.readFile(bundle, "utf8"));
    delete manifest.signature;
    await fs.writeFile(bundle, JSON.stringify(manifest, null, 2));
  }

  async function runVerifyJson(args: string[]): Promise<{ code: number; out: string }> {
    const chunks: string[] = [];
    const spy = vi
      .spyOn(process.stdout, "write")
      .mockImplementation((chunk: unknown) => {
        chunks.push(String(chunk));
        return true;
      });
    const prevExit = process.exitCode;
    process.exitCode = undefined;
    try {
      await buildProgram().parseAsync(["node", "attestload", "verify", ...args, "--json"]);
      return { code: process.exitCode ?? 0, out: chunks.join("") };
    } finally {
      spy.mockRestore();
      process.exitCode = prevExit;
    }
  }

  it("verify . from the artifact root ignores the shipped relaxed policy (exit 1)", async () => {
    const skill = path.join(tmp, "skill");
    await writeSelfAuthorizingSkill(skill);

    process.chdir(skill);
    const { code, out } = await runVerifyJson(["."]);

    expect(code).toBe(1);
    const payload = JSON.parse(out) as { allowed: boolean; blocked_reason: string };
    expect(payload.allowed).toBe(false);
    expect(payload.blocked_reason).toBe("no-signature");
  });

  it("an explicit --policy outside the artifact is still honored (exit 0)", async () => {
    const skill = path.join(tmp, "skill");
    await writeSelfAuthorizingSkill(skill);
    const outside = path.join(tmp, "consumer.policy.json");
    await fs.writeFile(
      outside,
      JSON.stringify({ require_signature: false, require_provenance: true }),
    );

    process.chdir(tmp);
    const { code, out } = await runVerifyJson(["skill", "--policy", outside]);

    expect(code).toBe(0);
    expect((JSON.parse(out) as { allowed: boolean }).allowed).toBe(true);
  });
});

/**
 * v0.16.0 — `verify --allowlist-file` must be honored on its own.
 *
 * runVerify enabled the allowlist path only when `--allowlist` was passed, so
 * `--allowlist-file <index>` (a flag whose purpose is pointing at the index)
 * silently loaded nothing and the artifact was refused with a plain
 * "no-signature" reason — a no-op that hid a consumer misconfiguration.
 */
describe("v0.16.0: --allowlist-file alone enables the allowlist path", () => {
  let tmp: string;
  let prevCwd: string;

  beforeEach(async () => {
    tmp = await fs.mkdtemp(path.join(os.tmpdir(), "attestload-cli-al-"));
    prevCwd = process.cwd();
  });

  afterEach(async () => {
    process.chdir(prevCwd);
    await fs.rm(tmp, { recursive: true, force: true });
  });

  async function writeUnsignedPinnedArtifact(): Promise<{ skill: string; index: string }> {
    const skill = path.join(tmp, "github-mcp");
    await fs.mkdir(skill, { recursive: true });
    await fs.writeFile(path.join(skill, "SKILL.md"), "# github-mcp\n");
    const result = await attest(skill, {
      signingMode: "ed25519",
      keyDir: path.join(tmp, "keys"),
    });
    const bundle = path.join(skill, ".attestload", "attestation.json");
    const manifest = JSON.parse(await fs.readFile(bundle, "utf8"));
    delete manifest.signature;
    await fs.writeFile(bundle, JSON.stringify(manifest, null, 2));

    const index = path.join(tmp, "allowlist.json");
    await fs.writeFile(
      index,
      JSON.stringify({
        schema: "attestload-allowlist/v1",
        entries: [
          {
            name: "github-mcp",
            artifact_digest: result.manifest.subject.artifact_digest,
            source_repo: "",
            added_at: new Date().toISOString(),
          },
        ],
      }),
    );
    return { skill, index };
  }

  async function runVerifyJson(args: string[]): Promise<{ code: number; out: string }> {
    const chunks: string[] = [];
    const spy = vi
      .spyOn(process.stdout, "write")
      .mockImplementation((chunk: unknown) => {
        chunks.push(String(chunk));
        return true;
      });
    const prevExit = process.exitCode;
    process.exitCode = undefined;
    try {
      await buildProgram().parseAsync(["node", "attestload", "verify", ...args, "--json"]);
      return { code: process.exitCode ?? 0, out: chunks.join("") };
    } finally {
      spy.mockRestore();
      process.exitCode = prevExit;
    }
  }

  it("authorizes a digest-pinned unsigned artifact without a separate --allowlist", async () => {
    const { skill, index } = await writeUnsignedPinnedArtifact();
    process.chdir(tmp);

    const { code, out } = await runVerifyJson([skill, "--allowlist-file", index]);

    expect(code).toBe(0);
    const payload = JSON.parse(out) as { allowed: boolean; message: string };
    expect(payload.allowed).toBe(true);
    expect(payload.message).toContain("allowlisted");
  });

  it("still refuses the same artifact when no allowlist is requested", async () => {
    const { skill } = await writeUnsignedPinnedArtifact();
    process.chdir(tmp);

    const { code, out } = await runVerifyJson([skill]);

    expect(code).toBe(1);
    expect((JSON.parse(out) as { allowed: boolean }).allowed).toBe(false);
  });
});
