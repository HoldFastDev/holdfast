// Non-recoverable local fixture. Implements Safe 1.4.1 transaction guard callbacks.
pragma solidity 0.8.30;

interface ISafeHash {
    function nonce() external view returns (uint256);
    function getTransactionHash(address,uint256,bytes memory,uint8,uint256,uint256,uint256,address,address,uint256)
        external view returns (bytes32);
}

contract PaymentGuard {
    ISafeHash public immutable wallet;
    bytes32 public immutable approved;
    address public immutable operator;
    address public immutable revoker;
    uint256 public immutable deadline;
    bool public revoked;

    constructor(ISafeHash account, bytes32 digest, address sender, address authority, uint256 until) {
        wallet = account;
        approved = digest;
        operator = sender;
        revoker = authority;
        deadline = until;
    }

    function supportsInterface(bytes4 id) external pure returns (bool) {
        return id == 0xe6d7a83a || id == 0x01ffc9a7;
    }

    function revoke() external {
        require(msg.sender == revoker, "revoker");
        revoked = true;
    }

    function checkTransaction(address to, uint256 value, bytes calldata data, uint8 operation,
        uint256 gasLimit, uint256 baseGas, uint256 gasPrice, address gasToken, address refund,
        bytes calldata, address sender) external view {
        require(msg.sender == address(wallet) && sender == operator, "operator");
        require(!revoked && block.timestamp < deadline, "inactive");
        // Safe 1.4.1 increments its nonce before invoking the guard.
        require(wallet.getTransactionHash(to,value,data,operation,gasLimit,baseGas,gasPrice,
            gasToken,refund,wallet.nonce()-1) == approved, "terms");
    }

    function checkAfterExecution(bytes32 digest, bool success) external view {
        require(msg.sender == address(wallet) && success && digest == approved, "result");
    }
}
