/**
 * Local ed25519 keypair lifecycle tests (v0.16.0 —
 * fix-corrupt-local-signing-key-silently-rotates-identity).
 *
 * The shipped v0.15.0 loader wrapped both key-file reads and their parse in one
 * `try { ... } catch { generateKeyPairSync(...) }`. Any failure — a truncated
 * PEM, a permissions error, or the partial state left by an interrupted write
 * (the pair is written as two separate files) — silently minted a NEW keypair
 * and overwrote the old material, rotating the machine's signing identity with
 * no warning. These tests pin the corrected contract:
 *
 *   - the private key is the single source of truth;
 *   - a pair is minted only when NEITHER file exists;
 *   - a present-but-unreadable private key is an error naming the path and is
 *     left byte-identical;
 *   - a missing/stale public key is re-derived from the private key, so the
 *     identity (and its fingerprint) does not change.
 */

import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { promises as fs } from "node:fs";
import { createHash, createPublicKey } from "node:crypto";
import * as os from "node:os";
import * as path from "node:path";

import { attest, loadOrCreateLocalKey } from "../src/attest.js";

let workspace: string;
let skillDir: string;
let keyDir: string;

/** sha256 of the SPKI DER — the fingerprint policy.ts pins in allowed_identities. */
function fingerprint(publicKeyPem: string): string {
  const der = createPublicKey(publicKeyPem).export({
    type: "spki",
    format: "der",
  });
  return "ed25519:" + createHash("sha256").update(der).digest("hex");
}

beforeEach(async () => {
  workspace = await fs.mkdtemp(path.join(os.tmpdir(), "attestload-key-"));
  skillDir = path.join(workspace, "skill");
  keyDir = path.join(workspace, "keys");
  await fs.mkdir(skillDir, { recursive: true });
  await fs.writeFile(path.join(skillDir, "SKILL.md"), "# demo skill\n");
});

afterEach(async () => {
  await fs.rm(workspace, { recursive: true, force: true });
});

describe("v0.16.0: local key material is never silently replaced", () => {
  it("mints a pair only when neither key file exists, then reuses it", async () => {
    const first = await loadOrCreateLocalKey(keyDir);
    expect(first.publicKeyPem).toContain("BEGIN PUBLIC KEY");

    const second = await loadOrCreateLocalKey(keyDir);
    expect(second.publicKeyPem).toBe(first.publicKeyPem);
    expect(fingerprint(second.publicKeyPem)).toBe(
      fingerprint(first.publicKeyPem),
    );
  });

  it("re-propagates a corrupt private key instead of minting over it", async () => {
    await fs.mkdir(keyDir, { recursive: true });
    const privPath = path.join(keyDir, "ed25519.key");
    const pubPath = path.join(keyDir, "ed25519.pub");
    const corrupt =
      "-----BEGIN PRIVATE KEY-----\nTRUNCATED\n-----END PRIVATE KEY-----\n";
    await fs.writeFile(privPath, corrupt, { mode: 0o600 });
    await fs.writeFile(pubPath, "not-a-pem\n");
    const before = await fs.readFile(privPath, "utf8");

    await expect(loadOrCreateLocalKey(keyDir)).rejects.toThrow(privPath);
    // The old behaviour overwrote this file with a fresh keypair.
    expect(await fs.readFile(privPath, "utf8")).toBe(before);
    // A failed load must not surface as a "signed" attestation either.
    await expect(
      attest(skillDir, { signingMode: "ed25519", keyDir }),
    ).rejects.toThrow(/unreadable/);
  });

  it("refuses to mint when only the public key survives", async () => {
    const seeded = await loadOrCreateLocalKey(keyDir);
    await fs.rm(path.join(keyDir, "ed25519.key"));

    await expect(loadOrCreateLocalKey(keyDir)).rejects.toThrow(
      /missing while .*ed25519\.pub exists/,
    );
    // The surviving public key is untouched (no silent rotation).
    expect(await fs.readFile(path.join(keyDir, "ed25519.pub"), "utf8")).toBe(
      seeded.publicKeyPem,
    );
  });

  it("heals a missing or stale public key from the private key without rotating identity", async () => {
    const seeded = await loadOrCreateLocalKey(keyDir);
    const privPem = await fs.readFile(path.join(keyDir, "ed25519.key"), "utf8");
    const pubPath = path.join(keyDir, "ed25519.pub");

    await fs.rm(pubPath);
    const recovered = await loadOrCreateLocalKey(keyDir);
    expect(fingerprint(recovered.publicKeyPem)).toBe(
      fingerprint(seeded.publicKeyPem),
    );
    expect(await fs.readFile(pubPath, "utf8")).toBe(seeded.publicKeyPem);

    // A mismatched pair (private key + some other public key) must sign with the
    // private key and embed ITS public key, never the unrelated one.
    const other = await loadOrCreateLocalKey(path.join(workspace, "other-keys"));
    await fs.writeFile(pubPath, other.publicKeyPem);
    const healed = await loadOrCreateLocalKey(keyDir);
    expect(fingerprint(healed.publicKeyPem)).toBe(
      fingerprint(seeded.publicKeyPem),
    );
    expect(await fs.readFile(privPath(keyDir), "utf8")).toBe(privPem);
    expect(await fs.readFile(pubPath, "utf8")).toBe(seeded.publicKeyPem);
  });
});

function privPath(dir: string): string {
  return path.join(dir, "ed25519.key");
}
