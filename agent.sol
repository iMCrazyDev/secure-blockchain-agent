// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @notice P-256 signature verifier using RIP-7212 precompile
contract P256RIP7212Tester {
    address constant P256_PRECOMPILE = 0x0000000000000000000000000000000000000100;

    bytes32 public constant P256_PUB_X =
        0xb6dc586b2d513bb0c8996cef0bc2c37aca7d904819e1757f49d89d602244ffe6;
    bytes32 public constant P256_PUB_Y =
        0x1be990d954ad21d68b2801b2f7cb9d2c6234157d516a20334f103f14210b48ce;

    event MessageAccepted(address indexed sender, string message, bytes32 hash);

    function submitSignedMessage(
        string calldata message,
        bytes32 r,
        bytes32 s
    ) external {
        bytes32 hash = sha256(bytes(message));
        bytes memory input = abi.encodePacked(hash, r, s, P256_PUB_X, P256_PUB_Y);
        (bool ok, bytes memory out) = P256_PRECOMPILE.staticcall(input);
        require(ok && out.length == 32 && abi.decode(out, (uint256)) == 1, "invalid P-256 signature");
        emit MessageAccepted(msg.sender, message, hash);
    }
}

// ERC-4337 types

struct UserOperation {
    address sender;
    uint256 nonce;
    bytes initCode;
    bytes callData;
    uint256 callGasLimit;
    uint256 verificationGasLimit;
    uint256 preVerificationGas;
    uint256 maxFeePerGas;
    uint256 maxPriorityFeePerGas;
    bytes paymasterAndData;
    bytes signature;
}

interface IEntryPoint {
    function depositTo(address account) external payable;
    function withdrawTo(address payable withdrawAddress, uint256 amount) external;
    function balanceOf(address account) external view returns (uint256);
}

/// @notice ERC-4337 Smart Account with P-256 signature verification
/// @dev Signature format: r(32) || s(32), verified via RIP-7212 precompile
contract P256SmartAccount {
    address internal constant P256_PRECOMPILE = 0x0000000000000000000000000000000000000100;
    uint256 internal constant SIG_VALIDATION_FAILED = 1;

    IEntryPoint public immutable entryPoint;

    bytes32 public pubX;
    bytes32 public pubY;

    uint256 public nonce;

    event OwnerKeyUpdated(bytes32 pubX, bytes32 pubY);
    event Executed(address indexed dest, uint256 value, bytes data, bytes result);

    modifier onlyEntryPoint() {
        require(msg.sender == address(entryPoint), "only entryPoint");
        _;
    }

    constructor(IEntryPoint _entryPoint, bytes32 _pubX, bytes32 _pubY) {
        entryPoint = _entryPoint;
        pubX = _pubX;
        pubY = _pubY;
        emit OwnerKeyUpdated(_pubX, _pubY);
    }

    receive() external payable {}

    function validateUserOp(
        UserOperation calldata userOp,
        bytes32 userOpHash,
        uint256 missingAccountFunds
    ) external returns (uint256 validationData) {
        require(msg.sender == address(entryPoint), "only entryPoint");

        // strict nonce
        require(userOp.nonce == nonce, "bad nonce");
        unchecked { nonce++; }

        // validate signature
        if (!_validateP256(userOpHash, userOp.signature)) {
            return SIG_VALIDATION_FAILED;
        }

        // prefund (optional; EntryPoint requests it)
        if (missingAccountFunds != 0) {
            (bool sent,) = payable(msg.sender).call{value: missingAccountFunds}("");
            sent;
        }

        // valid, no time constraints
        return 0;
    }

    function execute(address dest, uint256 value, bytes calldata data)
        external
        onlyEntryPoint
        returns (bytes memory ret)
    {
        (bool ok, bytes memory res) = dest.call{value: value}(data);
        require(ok, _revertMsg(res));
        emit Executed(dest, value, data, res);
        return res;
    }

    function executeBatch(address[] calldata dest, uint256[] calldata value, bytes[] calldata data)
        external
        onlyEntryPoint
    {
        require(dest.length == value.length && dest.length == data.length, "len mismatch");
        for (uint256 i = 0; i < dest.length; i++) {
            (bool ok, bytes memory res) = dest[i].call{value: value[i]}(data[i]);
            require(ok, _revertMsg(res));
            emit Executed(dest[i], value[i], data[i], res);
        }
    }

    // key rotation via AA (call this through execute(...) only)
    function setOwnerKey(bytes32 _pubX, bytes32 _pubY) external onlyEntryPoint {
        pubX = _pubX;
        pubY = _pubY;
        emit OwnerKeyUpdated(_pubX, _pubY);
    }

    // convenience: deposit ETH into EntryPoint for gas
    function addDeposit() external payable {
        entryPoint.depositTo{value: msg.value}(address(this));
    }

    function _validateP256(bytes32 userOpHash, bytes calldata sig) internal view returns (bool) {
        if (sig.length != 64) return false;

        bytes32 r;
        bytes32 s;
        // read from calldata
        assembly {
            r := calldataload(add(sig.offset, 0))
            s := calldataload(add(sig.offset, 32))
        }

        bytes32 digest = sha256(abi.encodePacked(userOpHash));
        bytes memory input = abi.encodePacked(digest, r, s, pubX, pubY);

        (bool ok, bytes memory out) = P256_PRECOMPILE.staticcall(input);
        if (!ok || out.length != 32) return false;

        return abi.decode(out, (uint256)) == 1;
    }

    function _revertMsg(bytes memory res) private pure returns (string memory) {
        if (res.length < 68) return "call failed";
        assembly { res := add(res, 0x04) }
        return abi.decode(res, (string));
    }
}

/// @notice Factory for counterfactual Smart Account deployment
contract P256SmartAccountFactory {
    IEntryPoint public immutable entryPoint;

    event AccountDeployed(address indexed account, bytes32 pubX, bytes32 pubY, bytes32 salt);

    constructor(IEntryPoint _entryPoint) {
        entryPoint = _entryPoint;
    }

    function getAddress(bytes32 pubX, bytes32 pubY, bytes32 salt) public view returns (address) {
        bytes memory creation = abi.encodePacked(
            type(P256SmartAccount).creationCode,
            abi.encode(entryPoint, pubX, pubY)
        );
        bytes32 h = keccak256(abi.encodePacked(bytes1(0xff), address(this), salt, keccak256(creation)));
        return address(uint160(uint256(h)));
    }

    function createAccount(bytes32 pubX, bytes32 pubY, bytes32 salt) public returns (P256SmartAccount account) {
        address addr = getAddress(pubX, pubY, salt);
        if (addr.code.length != 0) return P256SmartAccount(payable(addr));
        account = new P256SmartAccount{salt: salt}(entryPoint, pubX, pubY);
        emit AccountDeployed(address(account), pubX, pubY, salt);
    }
}

// ERC-4337 Paymaster interface

enum PostOpMode {
    opSucceeded,    // UserOp succeeded
    opReverted,     // UserOp reverted (still pay gas)
    postOpReverted  // PostOp itself reverted
}

interface IPaymaster {
    function validatePaymasterUserOp(
        UserOperation calldata userOp,
        bytes32 userOpHash,
        uint256 maxCost
    ) external returns (bytes memory context, uint256 validationData);

    function postOp(
        PostOpMode mode,
        bytes calldata context,
        uint256 actualGasCost
    ) external;
}

/// @notice Paymaster that sponsors gas for whitelisted addresses
contract WhitelistPaymaster is IPaymaster {
    IEntryPoint public immutable entryPoint;
    address public owner;

    mapping(address => bool) public whitelist;

    event AddressWhitelisted(address indexed account);
    event AddressRemovedFromWhitelist(address indexed account);
    event OwnerChanged(address indexed oldOwner, address indexed newOwner);
    event Deposited(uint256 amount);
    event Withdrawn(address indexed to, uint256 amount);

    modifier onlyOwner() {
        require(msg.sender == owner, "only owner");
        _;
    }

    modifier onlyEntryPoint() {
        require(msg.sender == address(entryPoint), "only entryPoint");
        _;
    }

    constructor(IEntryPoint _entryPoint) {
        entryPoint = _entryPoint;
        owner = msg.sender;
    }

    receive() external payable {
        deposit();
    }

    function addToWhitelist(address account) external onlyOwner {
        whitelist[account] = true;
        emit AddressWhitelisted(account);
    }

    function addBatchToWhitelist(address[] calldata accounts) external onlyOwner {
        for (uint256 i = 0; i < accounts.length; i++) {
            whitelist[accounts[i]] = true;
            emit AddressWhitelisted(accounts[i]);
        }
    }

    function removeFromWhitelist(address account) external onlyOwner {
        whitelist[account] = false;
        emit AddressRemovedFromWhitelist(account);
    }

    function removeBatchFromWhitelist(address[] calldata accounts) external onlyOwner {
        for (uint256 i = 0; i < accounts.length; i++) {
            whitelist[accounts[i]] = false;
            emit AddressRemovedFromWhitelist(accounts[i]);
        }
    }

    function isWhitelisted(address account) external view returns (bool) {
        return whitelist[account];
    }

    function transferOwnership(address newOwner) external onlyOwner {
        require(newOwner != address(0), "invalid owner");
        emit OwnerChanged(owner, newOwner);
        owner = newOwner;
    }

    function deposit() public payable {
        entryPoint.depositTo{value: msg.value}(address(this));
        emit Deposited(msg.value);
    }

    function withdraw(address payable to, uint256 amount) external onlyOwner {
        entryPoint.withdrawTo(to, amount);
        emit Withdrawn(to, amount);
    }

    function getDeposit() external view returns (uint256) {
        return entryPoint.balanceOf(address(this));
    }

    function validatePaymasterUserOp(
        UserOperation calldata userOp,
        bytes32 /*userOpHash*/,
        uint256 /*maxCost*/
    ) external override onlyEntryPoint returns (bytes memory context, uint256 validationData) {
        require(whitelist[userOp.sender], "sender not whitelisted");
        return (abi.encode(userOp.sender), 0);
    }

    function postOp(
        PostOpMode mode,
        bytes calldata context,
        uint256 actualGasCost
    ) external override onlyEntryPoint {
        (address sender) = abi.decode(context, (address));
        emit GasSponsored(sender, actualGasCost, mode);
    }

    event GasSponsored(address indexed sender, uint256 gasCost, PostOpMode mode);
}
