// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

// ERC-7201 namespaces. test/Constants.t.sol recomputes each value from its label.
// bootloader.storage.KeyConfig
bytes32 constant KEY_CONFIG_SLOT = 0xf64b49e8b37b9d31bea574c941739d07b6a4455653546cd72ad70a89d15ddb00;
// bootloader.storage.Activation
bytes32 constant ACTIVATION_SLOT = 0x1ed05c894ea5dafa629532c609e6dec9c12495fda7e7901e104f1789e0bc7600;
// bootloader.storage.UpdateNonce
bytes32 constant UPDATE_NONCE_SLOT = 0x3bc0c8dc13e033c2a3e066a99be3128c60723e4bfbd2388d0413afe16f1ca600;
// bootloader.storage.DelegationNonce
bytes32 constant DELEGATION_NONCE_SLOT = 0x0ae6b1c022a5f0f1e46c6a10565b45abe4dbe95f8e9020afbd27e1017a134000;
// bootloader.storage.Transports
bytes32 constant TRANSPORTS_SLOT = 0xa4908a18582b3c5476f53f0dd9b2f63152108f890a574829fa784a3a248a9000;

// Transient dispatch context. Both slots are scoped to the proxy.
// keccak256("bootloader.storage.PendingCaller")
bytes32 constant PENDING_CALLER_SLOT = 0x92a5b44c7eb9598846770fa56674240eeac7bac8dbdc59945f9c0a49fa0e158d;
// keccak256("bootloader.storage.TransportExecutor")
bytes32 constant TRANSPORT_EXECUTOR_SLOT = 0x5d8e4d1fda62f2c89d26544b8d189d9b013edda4c8d568a17adc16ed9ebdee92;

// CREATE2 and EIP-712
bytes32 constant ACCOUNT_SALT = bytes32(0);
bytes2 constant EIP712_PREFIX = 0x1901;
bytes32 constant DOMAIN_TYPEHASH =
    keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
bytes32 constant NAME_HASH = keccak256("Bootloader");
bytes32 constant VERSION_HASH = keccak256("1");
bytes32 constant MIGRATE_TYPEHASH =
    keccak256("Migrate(bytes32 state,address route,address implementation,bytes initData)");
bytes32 constant KEY_PROOF_TYPEHASH = keccak256("AcceptKey(bytes32 state,bytes32 nextSigners,uint256 index)");
bytes32 constant SIGNED_UPDATE_TYPEHASH = keccak256("SignedUpdate(bytes32 state,bytes execution,uint256 deadline)");

// ERC-7913
bytes4 constant INVALID_SIGNATURE = 0xffffffff;

// ERC-7710 and ERC-7579 single calls
bytes32 constant SINGLE_DEFAULT = bytes32(0);
bytes32 constant SINGLE_TRY = bytes32(bytes2(0x0001));
bytes32 constant DELEGATION_TYPEHASH = keccak256(
    "Delegation(bytes32 state,address redeemer,uint256 nonce,bytes32 mode,bytes execution,uint256 deadline,uint256 gasLimit,bytes updates)"
);
uint256 constant DELEGATION_GAS_RESERVE = 60_000;

// ERC-4337 and ERC-7821
address constant ENTRY_POINT_V09 = 0x433709009B8330FDa32311DF1C2AFA402eD8D009;
bytes4 constant UPDATE_VERSION = bytes4("BL01");
bytes32 constant VALIDATION_TYPEHASH =
    keccak256("ValidationUpdate(bytes4 version,bytes32 state,bytes32 userOpHash,bytes execution)");
bytes32 constant EXECUTION_TYPEHASH = keccak256("Execution(bytes32 state,bytes32 userOpHash)");
// execute selector, mode, bytes offset and bytes length precede abi.encode(Call[]).
uint256 constant EXECUTION_DATA_OFFSET = 4 + 3 * 32;
bytes32 constant ATOMIC_BATCH_MODE = bytes32(bytes1(0x01));
// Transient slot, keccak256("bootloader.storage.PendingExecution").
bytes32 constant PENDING_EXECUTION_SLOT = 0xbcae6251cf50b079dfe1a8c4df23ecb577f447e68b3eb75194d42fe4f8c95502;

// EIP-8141 at 7dbd3287. Helper tags are one byte and parameter IDs are full words.
library FrameConstants {
    address internal constant ENTRY_POINT = address(0xaa);
    address internal constant SECP256K1_VERIFIER = address(0x81a1);

    uint8 internal constant TXPARAM = 0x01;
    uint8 internal constant FRAMEPARAM = 0x02;
    uint8 internal constant HASCLAIM = 0x03;
    uint8 internal constant APPROVE = 0x04;

    uint256 internal constant SIG_HASH = 0x08;
    uint256 internal constant FRAME_COUNT = 0x09;
    uint256 internal constant CURRENT_FRAME_INDEX = 0x0a;

    uint256 internal constant RESOLVED_TARGET = 0x00;
    uint256 internal constant MODE = 0x02;
    uint256 internal constant ALLOWED_SCOPE = 0x06;
    uint256 internal constant SENDER = 0x02;
}
