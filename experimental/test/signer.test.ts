import { createHash } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import pq from "@kevaundray/lean-pq";
import { keccak256, toHex, type Hex } from "viem";
import { describe, expect, it, onTestFinished } from "vitest";
import { openBudget } from "../src/budget.js";
import { createSigner, LEAN_KEY_TYPE, verifyClaim } from "../src/signer.js";

// Public test seeds only. Never send funds to their accounts.
const seed = Buffer.alloc(32, 9);
const digest = keccak256(Buffer.from("derivault test"));
const publicKey = "0x81bb540acd7d0f1cbe22541a629baac7dfab8050723f30790d0a7f2f3896bea66adaf442";

function fixture(limit = 2) {
  const dir = mkdtempSync(join(tmpdir(), "derivault-signer-"));
  const budget = openBudget(join(dir, "requests.sqlite"), limit);
  onTestFinished(() => {
    budget.close();
    rmSync(dir, { recursive: true, force: true });
  });
  return budget;
}

describe("leanSPHINCS standard profile", () => {
  it("matches the Python reference public key and signature hash", async () => {
    // ethereum/lean-sphincs@e03316dff00781c6e11a9ddaba15d3f6b63a87d5
    // evm/test/LeanSphincs.t.sol python_key0_0, raw 36-byte message.
    expect(LEAN_KEY_TYPE).toBe("example.invalid/leanSPHINCS/e03316dff00781c6e11a9ddaba15d3f6b63a87d5/b10");
    const key = await pq.SphincsSecretKey.fromSeed(seed);
    expect(toHex(key.publicKey)).toBe(publicKey);
    const message = Buffer.from("bb0bc657e29b1da93f36178c3d9a6588904804df062e9ab44655cf14e2252d0eec4cbc7f", "hex");
    const signature = await key.sign(message);
    expect(signature).toHaveLength(5646);
    expect(createHash("sha256").update(signature).digest("hex"))
      .toBe("15372074798f2f30ef33ac27595a360b0b418336bb897f98d3b24a5bc4d3f5f9");
  });

  it("produces a resolved draft-8141 claim bound to the exact key and digest", async () => {
    const budget = fixture();
    const signer = await createSigner(seed, budget);
    const id = keccak256(publicKey);
    expect(signer.keyId).toBe(id);
    budget.enroll(id);
    const claim = await signer.sign(digest);
    const encoded = Buffer.from(claim.slice(2), "hex");
    expect(encoded).toHaveLength(5746);
    const message = Buffer.concat([Buffer.from(digest.slice(2), "hex"), Buffer.alloc(4)]);
    pq.sphincsVerify(Buffer.from(publicKey.slice(2), "hex"), message, encoded.subarray(100));
    expect(verifyClaim(id, digest, claim)).toBe(true);
    expect(verifyClaim(id, id, claim)).toBe(false);
    expect(verifyClaim(digest, digest, claim)).toBe(false);
    for (const offset of [0, 32, 64, 100, 5745]) {
      const damaged = Buffer.from(encoded);
      damaged[offset] = damaged[offset]! ^ 1;
      expect(verifyClaim(id, digest, toHex(damaged))).toBe(false);
    }
    for (const invalid of [claim.slice(0, -2), `${claim}00`, `${claim.slice(0, -1)}z`, "0x"]) {
      expect(verifyClaim(id, digest, invalid as Hex)).toBe(false);
    }
  });

  it("refuses untracked restores and charges failed, repeated and concurrent calls", async () => {
    const budget = fixture(3);
    await expect(createSigner(Buffer.alloc(31), budget)).rejects.toThrow(/32-byte/);
    const signer = await createSigner(seed, budget);
    await expect(signer.sign(digest)).rejects.toThrow(/missing/i);
    budget.enroll(signer.keyId);
    await expect(signer.sign("0x")).rejects.toThrow(/32-byte/);
    expect(budget.used(signer.keyId)).toBe(1);
    const [one, two, three] = await Promise.allSettled([signer.sign(digest), signer.sign(digest), signer.sign(digest)]);
    expect(one.status).toBe("fulfilled");
    expect(two).toEqual(one);
    expect(three.status).toBe("rejected");
    expect(budget.used(signer.keyId)).toBe(3);
    const restored = await createSigner(seed, budget);
    await expect(restored.sign(digest)).rejects.toThrow(/exhausted/);
    await expect((await createSigner(seed, fixture())).sign(digest)).rejects.toThrow(/missing/i);
  });
});
