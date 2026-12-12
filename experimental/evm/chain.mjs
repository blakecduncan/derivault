import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createPublicClient, createWalletClient, http } from "viem";
import { foundry } from "viem/chains";

// No fork, RPC override, saved keys or non-loopback traffic.
async function start() {
  const child = spawn("anvil", [
    "--host", "127.0.0.1", "--port", "0", "--no-cors", "--chain-id", "31337",
    "--accounts", "1", "--mnemonic-random", "--color", "never",
    "--base-fee", "0", "--gas-price", "0",
  ], { stdio: ["ignore", "pipe", "ignore"] });
  try {
    const port = await new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(Error("Timed out starting Anvil")), 10_000);
      const fail = () => { clearTimeout(timer); reject(Error("Cannot start Anvil")); };
      child.once("exit", fail);
      child.once("error", fail);
      let buffer = "";
      child.stdout.on("data", chunk => {
        buffer = (buffer + chunk).slice(-256);
        const match = buffer.match(/Listening on 127\.0\.0\.1:(\d+)\r?\n/);
        if (match) { clearTimeout(timer); resolve(Number(match[1])); }
      });
    });
    const config = { chain: foundry, pollingInterval: 100, transport: http("http://127.0.0.1:" + port, { retryCount: 0 }) };
    const rpc = createPublicClient(config);
    assert.equal(await rpc.getChainId(), 31337);
    assert.match(await rpc.request({ method: "web3_clientVersion" }), /anvil/i);
    const wallet = createWalletClient(config);
    const [payer] = await wallet.getAddresses();
    return { rpc, wallet, payer, stop: () => child.kill() };
  } catch (error) {
    child.kill();
    throw error;
  }
}

export async function withLocalChain(run) {
  const chain = await start();
  try { return await run(chain); }
  finally { chain.stop(); }
}
