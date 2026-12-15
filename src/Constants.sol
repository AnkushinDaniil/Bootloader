// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

// ERC-7201 namespaces. test/Constants.t.sol recomputes each value from its label.
// bootloader.storage.KeyConfig
bytes32 constant KEY_CONFIG_SLOT = 0xf64b49e8b37b9d31bea574c941739d07b6a4455653546cd72ad70a89d15ddb00;
// bootloader.storage.Activation
bytes32 constant ACTIVATION_SLOT = 0x1ed05c894ea5dafa629532c609e6dec9c12495fda7e7901e104f1789e0bc7600;
// bootloader.storage.UpdateNonce
bytes32 constant UPDATE_NONCE_SLOT = 0x3bc0c8dc13e033c2a3e066a99be3128c60723e4bfbd2388d0413afe16f1ca600;

// CREATE2 and EIP-712
bytes32 constant ACCOUNT_SALT = bytes32(0);
bytes2 constant EIP712_PREFIX = 0x1901;
bytes32 constant DOMAIN_TYPEHASH =
    keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
bytes32 constant NAME_HASH = keccak256("Bootloader");
bytes32 constant VERSION_HASH = keccak256("1");
bytes32 constant MIGRATE_TYPEHASH =
    keccak256("Migrate(bytes32 state,address route,address implementation,bytes initData)");
