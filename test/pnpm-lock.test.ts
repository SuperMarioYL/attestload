/**
 * pnpm lockfile key-shape tests (v0.16.0 —
 * fix-pnpm-legacy-lockfile-keys-fabricate-package-names).
 *
 * parsePnpmLock used to strip one leading "/" and split at the LAST "@", which
 * only understands pnpm 9's `<name>@<version>` keys. Lockfiles written by
 * pnpm 5-8 (lockfileVersion 5.x/6.0) key packages as `/<name>/<version>` and
 * append peers as `_<peer>@<ver>`; on those the old parser wrote fabricated
 * package names (`lodash/4.17.21`, `react-dom/18.2.0_react`) into the SIGNED
 * attestation's bill of materials. The legacy shape below is copied from a real
 * published lockfile (vite v2.9.9, lockfileVersion 5.3); the modern shapes stay
 * pinned so the fix cannot regress pnpm 9.
 */

import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { promises as fs } from "node:fs";
import * as os from "node:os";
import * as path from "node:path";

import { sbomFromLockfile } from "../src/sbom.js";

let tmp: string;

beforeEach(async () => {
  tmp = await fs.mkdtemp(path.join(os.tmpdir(), "attestload-pnpm-"));
});

afterEach(async () => {
  await fs.rm(tmp, { recursive: true, force: true });
});

async function packagesFor(lock: string): Promise<{ name: string; version: string; digest: string }[]> {
  await fs.writeFile(path.join(tmp, "pnpm-lock.yaml"), lock);
  const sbom = await sbomFromLockfile(tmp, "pnpm-lock.yaml");
  return sbom.packages.map((p) => ({
    name: p.name,
    version: p.version,
    digest: p.digest,
  }));
}

const LEGACY = `lockfileVersion: 5.3

packages:

  /lodash/4.17.21:
    resolution: {integrity: sha512-v2kDEe57lecTulaDIuNTPy3Ry4gLGJ6Z1O3vE1krgXZNrsQ+LFTGHVxVjcXPs17LhbZVGedAJv8XZ1tvj5FvSg==}
    dev: false

  /@algolia/autocomplete-core/1.5.0:
    resolution: {integrity: sha512-E7+VJwcvwMM8vPeaVn7fNUgix8WHV8A1WUeHDi2KHemCaaGc8lvUnP3QnvhMxiDhTe7OpMEv4o2TBUMyDgThaw==}
    dev: true

  /@algolia/autocomplete-preset-algolia/1.5.0_algoliasearch@4.11.0:
    resolution: {integrity: sha512-AAAA}
    dev: true

  /react-dom/18.2.0_react@18.2.0:
    resolution: {integrity: sha512-BBBB}
    dev: false
`;

const MODERN = `lockfileVersion: '9.0'

packages:

  lodash@4.17.21:
    resolution: {integrity: sha512-v2kDEe57lecTulaDIuNTPy3Ry4gLGJ6Z1O3vE1krgXZNrsQ+LFTGHVxVjcXPs17LhbZVGedAJv8XZ1tvj5FvSg==}

  '@scope/foo@1.0.0(bar@2.0.0)':
    resolution: {integrity: sha512-CCCC}
`;

describe("v0.16.0: pnpm lockfile key shapes", () => {
  it("parses legacy slash-form keys (lockfileVersion 5.x/6.0) into real package names", async () => {
    const pkgs = await packagesFor(LEGACY);
    const byName = new Map(pkgs.map((p) => [p.name, p]));

    expect(byName.get("lodash")?.version).toBe("4.17.21");
    expect(byName.get("@algolia/autocomplete-core")?.version).toBe("1.5.0");
    // `_<peer>@<ver>` suffix must not leak into name or version.
    expect(byName.get("@algolia/autocomplete-preset-algolia")?.version).toBe(
      "1.5.0",
    );
    expect(byName.get("react-dom")?.version).toBe("18.2.0");

    // The shipped v0.15.0 parser produced these fabricated shapes.
    for (const p of pkgs) {
      expect(p.name).not.toMatch(/\d+\.\d+/); // no version glued into the name
      expect(p.version).not.toMatch(/[_(@]/); // peer suffix fully stripped
    }
    expect(byName.has("lodash/4.17.21")).toBe(false);
    expect(byName.has("react-dom/18.2.0_react")).toBe(false);
  });

  it("keeps the modern pnpm 9 shapes (including peer groups) working", async () => {
    const pkgs = await packagesFor(MODERN);
    const byName = new Map(pkgs.map((p) => [p.name, p]));

    expect(byName.get("lodash")?.version).toBe("4.17.21");
    expect(byName.get("@scope/foo")?.version).toBe("1.0.0");
  });
});
