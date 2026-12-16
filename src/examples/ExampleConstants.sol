// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

// bootloader.storage.Activation
bytes32 constant ACTIVATION_SLOT = 0x1ed05c894ea5dafa629532c609e6dec9c12495fda7e7901e104f1789e0bc7600;

// bootloader.storage.Transports
bytes32 constant TRANSPORTS_SLOT = 0xa4908a18582b3c5476f53f0dd9b2f63152108f890a574829fa784a3a248a9000;

// Transient dispatch context. Both slots are scoped to the proxy.
// keccak256("bootloader.storage.PendingCaller")
bytes32 constant PENDING_CALLER_SLOT = 0x92a5b44c7eb9598846770fa56674240eeac7bac8dbdc59945f9c0a49fa0e158d;
// keccak256("bootloader.storage.PendingExecution").
bytes32 constant PENDING_EXECUTION_SLOT = 0xbcae6251cf50b079dfe1a8c4df23ecb577f447e68b3eb75194d42fe4f8c95502;

// Account updates
bytes32 constant CALL_TYPEHASH = keccak256("Call(address target,uint256 value,bytes data)");
bytes32 constant SIGNED_UPDATE_TYPEHASH = keccak256(
    "SignedUpdate(bytes32 state,address route,bytes[] updates,Call[] calls,uint256 deadline)Call(address target,uint256 value,bytes data)"
);

// ERC-1271 and ERC-7913
bytes32 constant ACCOUNT_SIGNATURE_TYPEHASH = keccak256("AccountSignature(bytes32 state,address caller,bytes32 hash)");
bytes4 constant INVALID_SIGNATURE = 0xffffffff;

// ERC-7579 modes accepted by the delegation manager callback
uint256 constant SINGLE_HEADER_SIZE = 20 + 32;
bytes32 constant SINGLE_DEFAULT = bytes32(0);
bytes32 constant SINGLE_TRY = bytes32(bytes2(0x0001));
bytes32 constant BATCH_TRY = bytes32(bytes2(0x0101));

// ERC-4337 and ERC-7821
address constant ENTRY_POINT_V09 = 0x433709009B8330FDa32311DF1C2AFA402eD8D009;
bytes4 constant UPDATE_VERSION = bytes4("BL01");
bytes32 constant VALIDATION_TYPEHASH =
    keccak256("ValidationUpdate(bytes4 version,bytes32 state,bytes32 userOpHash,bytes execution)");
bytes32 constant EXECUTION_TYPEHASH = keccak256("Execution(bytes32 state,bytes32 userOpHash)");
// execute selector, mode, bytes offset and bytes length precede abi.encode(Call[]).
uint256 constant EXECUTION_DATA_OFFSET = 4 + 3 * 32;
bytes32 constant ATOMIC_BATCH_MODE = bytes32(bytes1(0x01));
