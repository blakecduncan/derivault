// Uses only a new child Anvil and synthetic keys. Never reads a configured RPC.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import {
  ContractFunctionRevertedError, getContractAddress,
  keccak256, size, stringToHex, toHex, zeroHash,
} from "viem";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import { withLocalChain } from "./chain.mjs";
import { accountDomain, openHolder, paymentDigest, verifyClaim } from "../dist/node.js";

async function run(work, { rpc, wallet, payer }, handoff) {
  const { abi, bytecode } = JSON.parse(readFileSync(join(work, "out/FixtureAccount.sol/FixtureAccount.json"), "utf8"));
  const counter = join(work, "requests.sqlite");
  const fresh = openHolder(counter);
  const setup = await fresh.createRecovery({
    chainId: 31337n, origin: "https://rivo.invalid", index: 0,
    account: getContractAddress({ from: payer, nonce: 0n }),
  }).finally(() => fresh.close());
  const { phrase, authority } = setup;
  const mined = async hash => {
    const receipt = await rpc.waitForTransactionReceipt({ hash, timeout: 12_000 });
    assert.equal(receipt.status, "success");
    return receipt;
  };
  const address = authority.account;
  const read = (functionName, args = []) => rpc.readContract({ address, abi, functionName, args });
  const simulate = (functionName, args) => rpc.simulateContract({ account: payer, address, abi, functionName, args });
  const send = async (name, args) => {
    const { request } = await simulate(name, args);
    await mined(await wallet.writeContract(request));
  };
  const rejects = async (name, args, expected) => {
    await assert.rejects(simulate(name, args), error => {
      const revert = error.walk?.(item => item instanceof ContractFunctionRevertedError);
      return revert?.data?.errorName === expected;
    });
  };
  const to = toHex(randomBytes(20));
  const snapshot = async () => ({
    epoch: await read("epoch"), active: await read("active"), nonce: await read("nonce"), to, value: 1n,
  });
  const pay = proof => send("pay", [to, 1n, proof]);
  let original, oldUnlock, legacySignature, frameBytes;
  const replace = async (holder, device, state) => {
    const recovery = await holder.restoreRecovery(authority, phrase);
    const consent = await recovery.replace(state, device.keyId);
    const accept = await device.accept(state);
    await rejects("change", [device.keyId, accept, accept], "WrongProof");
    await rejects("change", [device.keyId, consent, consent], "WrongProof");
    const args = [device.keyId, consent, accept];
    await send("change", args);
    assert.equal(await read("active"), device.keyId);
    await rejects("change", args, "InvalidDevice");
  };
  async function onOriginal(prf, legacy) {
    const deployment = await mined(await wallet.deployContract({
      account: payer, abi, bytecode: bytecode.object, value: 2n,
      args: [keccak256(stringToHex(authority.origin)), authority.index, authority.recovery, legacy.address],
    }));
    assert.equal(deployment.contractAddress.toLowerCase(), address.toLowerCase());
    assert.equal(await read("domain"), accountDomain(authority));
    const legacyProof = state => legacy.sign({ hash: paymentDigest(authority, state) });
    await pay(await legacyProof(await snapshot()));
    assert.equal(await rpc.getBalance({ address: to }), 1n);
    console.log("PASS  Original ECDSA signer paid one local wei.");
    const holder = openHolder(counter);
    try {
      original = await holder.createDevice(authority, prf);
      const device = await holder.unlockDevice(authority, prf, original);
      await replace(holder, device, await snapshot());
      const state = await snapshot();
      legacySignature = await legacyProof(state);
      await rejects("pay", [to, 1n, legacySignature], "WrongAuthority");
      await pay(await device.pay(state));
      assert.equal(await rpc.getBalance({ address: to }), 2n);
      assert.equal(await rpc.getBalance({ address }), 0n);
      // Intentionally keep a copy for the "phone A comes back" control.
      oldUnlock = new Uint8Array(prf);
      console.log("PASS  Device A paid with leanSPHINCS. The account rejected a fresh legacy signature.");
    } finally { holder.close(); }
  }
  async function onReplacement(prf, collect) {
    const holder = openHolder(counter);
    try {
      assert.equal(await rpc.getBalance({ address }), 0n);
      assert.equal(holder.requests(authority.recovery), 1);
      await assert.rejects(holder.unlockDevice(authority, prf, original), { name: "OperationError" });
      const locked = await holder.createDevice(authority, prf);
      const device = await holder.unlockDevice(authority, prf, locked);
      const before = await snapshot();
      await replace(holder, device, before);
      assert.equal(await read("retired", [original.keyId]), true);
      console.log("PASS  Recovery approved B and retired A before collection.");
      await collect();
      // A spent the last prefunded wei. B can spend only the fresh deposit.
      assert.equal(await rpc.getBalance({ address }), 1n);
      const state = await snapshot();
      const old = await holder.unlockDevice(authority, oldUnlock, original);
      const stale = await old.pay(before);
      assert(verifyClaim(old.keyId, paymentDigest(authority, before), stale));
      await rejects("pay", [to, 1n, stale], "WrongProof");
      await rejects("change", [old.keyId, "0x", "0x"], "InvalidDevice");
      const current = await device.pay(state);
      await rejects("pay", [to, 2n, current], "WrongProof");
      await rejects("pay", [to, 1n, current.slice(0, -2)], "WrongProof");
      await pay(current);
      await rejects("pay", [to, 1n, current], "WrongProof");
      assert.equal(await read("nonce"), 3n);
      assert.equal(await rpc.getBalance({ address: to }), 3n);
      assert.equal(await rpc.getBalance({ address }), 0n);
      console.log("PASS  B spent the new deposit. The account rejected A’s valid signature and a replay.");
      const next = await snapshot();
      const frame = await device.signTransferFrame(next);
      assert(verifyClaim(device.keyId, frame.digest, frame.claim));
      frameBytes = size(frame.serialized);
      console.log("PASS  Offline draft frame signed and verified (" + frameBytes + " bytes). No broadcast.");
      const admin = await holder.restoreRecovery(authority, phrase);
      await send("change", [zeroHash, await admin.revoke(next), "0x"]);
      const suspended = await snapshot();
      assert.equal(suspended.active, zeroHash);
      await rejects("pay", [to, 1n, await device.pay(next)], "WrongAuthority");
      await rejects("pay", [to, 1n, legacySignature], "WrongAuthority");
      assert.equal(holder.requests(admin.keyId), 3);
      console.log("PASS  Recovery suspended spending without re-enabling ECDSA.");
      // After suspension only a fresh key can be admitted. This final request
      // uses a synthetic wrapping key, even in the two-browser drill.
      const extraPrf = randomBytes(32);
      try {
        const locked = await holder.createDevice(authority, extraPrf);
        const fresh = await holder.unlockDevice(authority, extraPrf, locked);
        await replace(holder, fresh, suspended);
        await rejects("pay", [to, 1n, legacySignature], "WrongAuthority");
        const final = await snapshot();
        await mined(await wallet.sendTransaction({ account: payer, to: address, value: 1n }));
        await pay(await fresh.pay(final));
        assert.equal(await rpc.getBalance({ address: to }), 4n);
        assert.equal(await read("retired", [device.keyId]), true);
        assert.equal(await read("retired", [original.keyId]), true);
        console.log("PASS  A fresh test key resumed payments after suspension. Both retired keys stayed retired.");
      } finally { extraPrf.fill(0); }
    } finally { holder.close(); }
  }
  try {
    if (handoff) await handoff({
      phrase, onOriginal, onReplacement, chain: { rpc, wallet, payer },
      origin: authority.origin, destination: address,
    });
    else {
      await onOriginal(randomBytes(32), privateKeyToAccount(generatePrivateKey()));
      await onReplacement(randomBytes(32), async () => {
        await mined(await wallet.sendTransaction({ account: payer, to: address, value: 1n }));
      });
    }
    assert.equal(await read("epoch"), 4n);
    const payments = Number(await read("nonce"));
    assert.equal(payments, 4);
    return { payments, frameBytes };
  } finally { oldUnlock?.fill(0); }
}

// Optional trusted in-process browser harness. Never supply untrusted callbacks.
export async function exercise(handoff) {
  const work = mkdtempSync(join(tmpdir(), "derivault-evm-"));
  try {
    const script = fileURLToPath(new URL("./build.sh", import.meta.url));
    const output = execFileSync("bash", [script, work], { encoding: "utf8", timeout: 180_000 });
    const summary = output.match(/Suite result: ok\. (\d+) passed; 0 failed; 0 skipped/);
    assert(summary && Number(summary[1]) === 36, "Expected the full pinned reference suite");
    console.log("PASS  All 36 pinned Ethereum verifier tests passed.");
    const result = await withLocalChain(chain => run(work, chain, handoff));
    return { ...result, referenceTests: Number(summary[1]) };
  } finally { rmSync(work, { recursive: true, force: true }); }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  await exercise();
}
