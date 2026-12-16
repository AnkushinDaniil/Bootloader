// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

// ERC-7201 namespaces. test/Constants.t.sol recomputes each value from its label.
// leanaccount.storage.LeanAccount
bytes32 constant SIGNER_STORAGE = 0x5c08e982f7811d8b28e0836222868ad6f68ac86c2eb628c4952fc30085a29b00;

// CREATE2 and EIP-712
bytes32 constant ACCOUNT_SALT = bytes32(0);
bytes2 constant EIP712_PREFIX = 0x1901;
bytes32 constant DOMAIN_TYPEHASH =
    keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
bytes32 constant NAME_HASH = keccak256("Bootloader");
bytes32 constant VERSION_HASH = keccak256("1");
bytes32 constant EXECUTE_TYPEHASH = keccak256("Execute(bytes32 state,address route,bytes[] calls)");
bytes32 constant KEY_PROOF_TYPEHASH = keccak256("AcceptKey(bytes32 state,bytes32 nextSigners,uint256 index)");
