# Expensive contract with gas-heavy patterns
# SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;

contract ExpensiveContract {
    mapping(uint => uint) public data;
    mapping(address => uint) public balances;
    event DataUpdated(uint indexed id, uint value, address updater, uint timestamp, uint extra);
    event BulkUpdate(uint id, uint value);

    // BAD: SSTORE in loop
    function batchWrite(uint[] memory ids, uint[] memory values) public {
        for (uint i = 0; i < ids.length; i++) {
            data[ids[i]] = values[i]; // 20k gas each
        }
    }

    // BAD: repeated SLOAD
    function computeValue(uint id) public view returns (uint) {
        return data[id] + data[id] + data[id]; // 3 cold SLOADs
    }

    // BAD: external calls in loop
    function distributeRewards(address[] memory recipients, uint[] memory amounts) public {
        for (uint i = 0; i < recipients.length; i++) {
            (bool ok,) = recipients[i].call{value: amounts[i]}("");
            require(ok);
        }
    }

    // BAD: excessive LOG topics
    function logEverything(uint id) public {
        uint val = data[id];
        emit DataUpdated(id, val, msg.sender, block.timestamp, block.number);
    }

    // BAD: memory concatenation in loop
    function concatenateIds(uint[] memory ids) public pure returns (bytes memory) {
        bytes memory result;
        for (uint i = 0; i < ids.length; i++) {
            result = abi.encodePacked(result, ids[i]); // reallocates each time
        }
        return result;
    }
}
