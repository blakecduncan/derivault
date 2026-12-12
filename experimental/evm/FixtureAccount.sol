// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {LeanSphincs} from "./LeanSphincs.sol";

/// Disposable integration fixture for chain 31337 only. Never deploy to a public chain.
contract FixtureAccount {
    LeanSphincs private immutable verifier;
    bytes32 public immutable domain;
    bytes32 public immutable recovery;
    address private immutable legacy;
    bytes32 public active;
    uint256 public epoch;
    uint256 public nonce;
    mapping(bytes32 => bool) public retired;

    error WrongAuthority();
    error InvalidDevice();
    error InvalidPayment();
    error WrongProof();

    receive() external payable {}

    constructor(bytes32 originHash, uint32 index, bytes32 recoveryId, address original) payable {
        require(block.chainid == 31337 && recoveryId != 0 && original != address(0));
        domain = keccak256(abi.encode(
            keccak256("derivault.lab.v2/account"), block.chainid, address(this), index, originHash, recoveryId
        ));
        recovery = recoveryId;
        legacy = original;
        verifier = new LeanSphincs();
    }

    // Stand in for client support with Ethereum's reference Solidity verifier.
    function verify(bytes calldata input, bytes32 key, bytes32 digest) private view {
        if (
            input.length != 5746 || bytes32(input[:32]) != key || bytes32(input[32:64]) != digest
                || keccak256(input[64:100]) != key
        ) revert WrongProof();
        if (!verifier.verify(
            bytes32(bytes18(input[64:82])), bytes32(bytes18(input[82:100])), digest, bytes32(0), input[100:]
        )) revert WrongProof();
    }

    // A holder may suspend spending (next = 0) without access to a lost device.
    // Replacements must also demonstrate possession of their new key.
    function change(bytes32 next, bytes calldata consent, bytes calldata acceptance) external {
        if ((epoch > 0 && next == active) || next == recovery || retired[next]) revert InvalidDevice();
        verify(consent, recovery, keccak256(abi.encode(
            keccak256("derivault.lab.v2/recover"), domain, epoch, active, next
        )));
        if (next != 0) {
            verify(acceptance, next, keccak256(abi.encode(
                keccak256("derivault.lab.v2/accept"), domain, epoch, active, next
            )));
        } else if (acceptance.length != 0) {
            revert InvalidDevice();
        }
        if (active != 0) retired[active] = true;
        active = next;
        epoch++;
    }

    function pay(address payable to, uint256 amount, bytes calldata signature) external {
        if (to == address(0) || amount == 0) revert InvalidPayment();
        bytes32 digest = keccak256(abi.encode(
            keccak256("derivault.lab.v2/pay"), domain, epoch, active, nonce, to, amount
        ));
        if (epoch == 0) {
            if (signature.length != 65 || ecrecover(
                digest, uint8(signature[64]), bytes32(signature[:32]), bytes32(signature[32:64])
            ) != legacy) revert WrongAuthority();
        } else {
            if (active == 0 || signature.length == 65) revert WrongAuthority();
            verify(signature, active, digest);
        }
        nonce++;
        (bool ok,) = to.call{value: amount}("");
        if (!ok) revert InvalidPayment();
    }
}
