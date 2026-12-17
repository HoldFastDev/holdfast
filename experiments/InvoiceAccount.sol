// Local test fixture only. No upgrades, administration, modules or general execution.
pragma solidity 0.8.30;

contract TestCredit {
    mapping(address => uint256) public balanceOf;

    constructor() { balanceOf[msg.sender] = 100; }

    function transfer(address recipient, uint256 amount) external returns (bool) {
        balanceOf[msg.sender] -= amount;
        balanceOf[recipient] += amount;
        return true;
    }
}

contract InvoiceAccount {
    TestCredit public immutable asset;
    address public immutable operator;
    address public immutable payee;
    uint256 public immutable cap;
    bool public paid;

    constructor(address signer, address recipient, uint256 maximum) {
        operator = signer;
        payee = recipient;
        cap = maximum;
        asset = new TestCredit();
    }

    function pay(address recipient, uint256 amount) external {
        require(msg.sender == operator, "operator");
        require(!paid && recipient == payee && amount > 0 && amount <= cap, "invoice");
        paid = true;
        require(asset.transfer(recipient, amount), "transfer");
    }
}
