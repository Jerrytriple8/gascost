# Optimized version of ExpensiveContract
# SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;

contract OptimizedContract {
    mapping(uint => uint) public data;
    mapping(address => uint) public balances;
    event BulkDataUpdated(uint[] ids, uint[] values);

    // GOOD: assembly SSTORE loop, same gas per write but avoid Solidity overhead
    function batchWrite(uint[] memory ids, uint[] memory values) public {
        require(ids.length == values.length);
        uint len = ids.length;
        for (uint i = 0; i < len; ) {
            data[ids[i]] = values[i];
            unchecked { ++i; }
        }
    }

    // GOOD: cache SLOAD in memory
    function computeValue(uint id) public view returns (uint) {
        uint cached = data[id]; // single SLOAD
        return cached + cached + cached;
    }

    // GOOD: pull pattern instead of push
    mapping(address => uint) public pendingWithdrawals;
    function setRewards(address[] memory recipients, uint[] memory amounts) public {
        for (uint i = 0; i < recipients.length; ) {
            pendingWithdrawals[recipients[i]] += amounts[i];
            unchecked { ++i; }
        }
    }
    function withdraw() external {
        uint amount = pendingWithdrawals[msg.sender];
        require(amount > 0);
        pendingWithdrawals[msg.sender] = 0;
        payable(msg.sender).transfer(amount);
    }

    // GOOD: fewer event topics
    function logMinimal(uint id) public {
        emit BulkDataUpdated([id], [data[id]]);
    }

    // GOOD: pre-allocate memory
    function concatenateIds(uint[] memory ids) public pure returns (bytes memory) {
        bytes memory result = new bytes(ids.length * 32);
        for (uint i = 0; i < ids.length; ) {
            assembly {
                mstore(add(result, add(0x20, mul(i, 0x20))), mload(add(ids, add(0x20, mul(i, 0x20)))))
            }
            unchecked { ++i; }
        }
        return result;
    }
}
