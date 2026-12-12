// Offline API walkthrough. Only generated inputs, no RPC or account execution.
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { toHex, zeroHash } from "viem";
import { openRecoveryVault } from "./index.js";
import { changeDigest, openHolder, verifyClaim } from "./node.js";

async function demonstrate(folder: string) {
  const db = join(folder, "counter.sqlite");
  const first = openHolder(db);
  const { phrase, authority } = await first.createRecovery({
    origin: "https://rivo.invalid", chainId: 31337n, account: toHex(randomBytes(20)), index: 0,
  }).finally(() => first.close());

  const scope = { app: authority.origin, account: authority.index, record: "receipt-1" };
  const receipt = randomBytes(32);
  const vault = openRecoveryVault(phrase);
  const sealed = await vault.seal(scope, receipt).finally(() => vault.close());

  const restored = openRecoveryVault(phrase);
  const bytes = await restored.open(scope, sealed).finally(() => restored.close());
  assert(receipt.equals(bytes));
  console.log("PASS  Recovery opened the original record without a device credential.");

  const holder = openHolder(db);
  const prf = randomBytes(32); // The Rivo drill obtains this from virtual WebAuthn.
  try {
    const admin = await holder.restoreRecovery(authority, phrase);
    const locked = await holder.createDevice(authority, prf);
    const device = await holder.unlockDevice(authority, prf, locked);
    const state = { epoch: 0n, active: zeroHash };
    const consent = await admin.replace(state, device.keyId);
    const acceptance = await device.accept(state);
    const digest = changeDigest(authority, state, device.keyId, "recover");
    assert(verifyClaim(admin.keyId, digest, consent));
    assert(verifyClaim(device.keyId, changeDigest(authority, state, device.keyId, "accept"), acceptance));
    assert(!verifyClaim(admin.keyId, digest, acceptance));
    console.log("PASS  Independent leanSPHINCS recovery and device signatures verified.");

    const isolated = openHolder(join(folder, "missing.sqlite"));
    try {
      await assert.rejects(isolated.restoreRecovery(authority, phrase), /counter/);
      console.log("PASS  A clean signer refused recovery without the request counter.");
    } finally { isolated.close(); }
  } finally {
    prf.fill(0);
    holder.close();
  }
}
const folder = mkdtempSync(join(tmpdir(), "derivault-offline-"));
try { await demonstrate(folder); }
finally { rmSync(folder, { recursive: true, force: true }); }
