#!/usr/bin/env bash
set -euo pipefail
# Called with a new temporary build directory by the local test runner.
source_dir="$(cd "$(dirname "$0")" && pwd)"
cd "${1:?temporary directory required}"
mkdir src test
cp "$source_dir/FixtureAccount.sol" src/
revision=e03316dff00781c6e11a9ddaba15d3f6b63a87d5
fetch_reference() {
  local file="$1" digest="$2"
  curl --proto '=https' --proto-redir '=https' --retry 2 --max-time 45 -fsSL \
    "https://raw.githubusercontent.com/ethereum/lean-sphincs/$revision/evm/$file" -o "$file"
  printf '%s  %s\n' "$digest" "$file" | shasum -a 256 -c -
}
fetch_reference foundry.toml ee81c574b1cf3aafa8f16fab0129e064d2eb013609d78b27803934e82db0eb47
fetch_reference src/LeanSphincs.sol f12b0f0beafafae0b6d71f5877da4e96ccd5dbb5e083c8f817e3e257221bf50e
fetch_reference test/LeanSphincs.t.sol 99dcd73810fea1e872decee78fec5b56ed32525eda7f4eb3f33c34e5305abcb7
forge test --summary
