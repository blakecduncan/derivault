import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { concatHex, keccak256, sliceHex, zeroAddress, zeroHash, type Hex } from "viem";
import { expect, it } from "vitest";
import { openBudget } from "../src/budget.js";
import { frameDigest, signFrame, type FrameTransfer } from "../src/frame.js";
import { createSigner, verifyClaim } from "../src/signer.js";

// Public test vector seed 09...09, account and receiver are synthetic.
const tx: FrameTransfer = {
  chainId: 31337n,
  account: "0x1111111111111111111111111111111111111111",
  keyId: "0x46a27a89d3156055cb22c7b14daadf7bf8a9e723685da9d946d5037abe6b762c",
  nonce: 0n,
  to: "0x2222222222222222222222222222222222222222",
  value: 1n,
};

it("matches separately encoded Foundry cast RLP and Keccak fixtures for the pinned draft", async () => {
  // Independently assembled the elided and full frame arrays via cast to-rlp,
  // cast keccak and the native leanVM signer. No Ethereum client was involved.
  const expected = "0xfc9e22bc301acdd54c5e475f260a80c32fefc954ba935b7a361c13091e6f3ad4";
  expect(frameDigest(tx)).toBe(expected);
  const dir = mkdtempSync(join(tmpdir(), "derivault-frame-"));
  const budget = openBudget(join(dir, "requests.sqlite"));
  try {
    const signer = await createSigner(Buffer.alloc(32, 9), budget);
    budget.enroll(signer.keyId);
    const input = { ...tx };
    const signing = signFrame(input, signer);
    input.value = 2n; // The transfer was already captured before the async signature.
    const { digest, serialized, transactionHash, claim } = await signing;
    expect(digest).toBe(expected);
    expect(transactionHash).toBe("0x7bd1aa4561b5cab159db7927c6a04d1b05bb28986d7ac9ba2dbce4c681657a51");
    expect(keccak256(serialized)).toBe("0xab5a51b5939fce57d29456d007bc45e4a70c0192658055deb7503aaaa4f425b4");
    expect(serialized).toContain(concatHex([tx.keyId, zeroHash, sliceHex(claim, 64)]).slice(2));
    expect(verifyClaim(tx.keyId, digest, claim)).toBe(true);
    for (const change of [
      { chainId: 1n }, { nonce: 1n }, { account: tx.to }, { to: tx.account },
      { keyId: digest }, { value: 2n },
    ]) {
      expect(verifyClaim(tx.keyId, frameDigest({ ...tx, ...change }), claim)).toBe(false);
    }
    await expect(signFrame({ ...tx, keyId: digest }, signer)).rejects.toThrow(/wrong frame signer/i);
    await expect(signFrame(input, { keyId: tx.keyId, sign: async () => claim })).rejects.toThrow(/invalid frame claim/i);
    expect(budget.used(tx.keyId)).toBe(1);
  } finally {
    budget.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

it("refuses invalid fields, reserved nonces and unsupported calldata", () => {
  for (const change of [
    { nonce: -1n }, { nonce: (1n << 64n) - 1n }, { chainId: 1n << 256n },
    { chainId: 0n }, { account: zeroAddress }, { to: "0x12" as Hex },
    { value: 0n }, { value: 1n << 256n }, { keyId: zeroHash }, { data: "0x0102" },
  ]) {
    expect(() => frameDigest({ ...tx, ...change })).toThrow();
  }
});
