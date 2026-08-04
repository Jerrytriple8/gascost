"""Gas optimization suggestions based on detected patterns."""

from dataclasses import dataclass, field
from .analyzer import AnalysisResult, Pattern


@dataclass
class Suggestion:
    pattern_kind: str
    severity: str
    title: str
    description: str
    savings_estimate: str
    code_example: str
    location: int = 0


# Pattern -> suggestion mapping
SUGGESTION_DB = {
    "sstore_in_loop": Suggestion(
        pattern_kind="sstore_in_loop",
        severity="high",
        title="SSTORE in loop detected",
        description=(
            "Storage writes inside loops are extremely expensive. Each SSTORE costs 20,000 gas "
            "for zero->nonzero transitions. A loop of N iterations multiplies this cost by N."
        ),
        savings_estimate="Up to 20,000 gas per iteration saved",
        code_example="""\
// Bad: SSTORE in loop
function bad(uint[] memory values) public {
    for (uint i = 0; i < values.length; i++) {
        data[i] = values[i];  // 20,000 gas each
    }
}

// Good: Use memory, write once with assembly
function good(uint[] memory values) public {
    uint len = values.length;
    assembly {
        let slot := data.slot
        for { let i := 0 } lt(i, len) { i := add(i, 1) {
            sstore(add(slot, i), mload(add(values, add(0x20, mul(i, 0x20)))))
        }
    }
}""",
    ),
    "repeated_sload": Suggestion(
        pattern_kind="repeated_sload",
        severity="medium",
        title="Repeated SLOAD operations",
        description=(
            "Multiple SLOAD operations for the same or nearby storage slots detected. "
            "Each cold SLOAD costs 2,100 gas. Cache the value in a local variable instead."
        ),
        savings_estimate="2,100 gas per avoided cold SLOAD, 100 per warm",
        code_example="""\
// Bad: Multiple SLOAD
function bad() public view returns (uint) {
    return data + data + data;  // 3 SLOAD operations
}

// Good: Cache in memory
function good() public view returns (uint) {
    uint cached = data;  // 1 SLOAD
    return cached + cached + cached;
}""",
    ),
    "excessive_logging": Suggestion(
        pattern_kind="excessive_logging",
        severity="low",
        title="Excessive LOG operations",
        description=(
            "Many LOG operations detected in proximity. Each topic costs 375 additional gas. "
            "Consider combining events or reducing topics."
        ),
        savings_estimate="375 gas per removed topic",
        code_example="""\
// Bad: Many small events
emit Transfer(from, to, amount);
emit Approval(from, to, amount);
emit Metadata(from, block.timestamp);

// Good: Combined event
emit FullTransfer(from, to, amount, block.timestamp);""",
    ),
    "call_in_loop": Suggestion(
        pattern_kind="call_in_loop",
        severity="critical",
        title="External CALL in loop",
        description=(
            "External calls in loops are dangerous and expensive. Each CALL costs at minimum "
            "2,600 gas (cold) plus execution gas. Risk of reentrancy and gas griefing."
        ),
        savings_estimate="2,600+ gas per iteration + execution gas",
        code_example="""\
// Bad: CALL in loop
function bad(address[] memory recipients, uint[] memory amounts) public {
    for (uint i = 0; i < recipients.length; i++) {
        recipients[i].call{value: amounts[i]}("");  // expensive + reentrancy risk
    }
}

// Good: Pull pattern or single multicall
mapping(address => uint) public pendingWithdrawals;
function withdraw() external {
    uint amount = pendingWithdrawals[msg.sender];
    pendingWithdrawals[msg.sender] = 0;
    payable(msg.sender).transfer(amount);
}""",
    ),
    "large_memory_access": Suggestion(
        pattern_kind="large_memory_access",
        severity="medium",
        title="Large memory allocation detected",
        description=(
            "Accessing memory at high offsets triggers memory expansion. "
            "Memory cost grows quadratically: 3*w + w²/512."
        ),
        savings_estimate="Depends on size; quadratic growth above 724 bytes",
        code_example="""\
// Bad: Growing memory in loop
bytes memory result;
for (uint i = 0; i < items.length; i++) {
    result = abi.encodePacked(result, items[i]);  // reallocates each time
}

// Good: Pre-allocate or use calldata
bytes memory result = new bytes(totalSize);
uint offset;
for (uint i = 0; i < items.length; i++) {
    assembly {
        mstore(add(result, add(0x20, offset)), mload(add(items, add(0x20, mul(i, 0x20)))))
        offset := add(offset, 0x20)
    }
}""",
    ),
}


def get_suggestions(result: AnalysisResult) -> list[Suggestion]:
    """Generate optimization suggestions from analysis result."""
    suggestions = []
    seen = set()

    # Collect all patterns from top-level and per-function
    all_patterns: list[Pattern] = list(result.patterns)
    for func in result.functions:
        all_patterns.extend(func.patterns)

    for pat in all_patterns:
        key = (pat.kind, pat.location)
        if key in seen:
            continue
        seen.add(key)
        if pat.kind in SUGGESTION_DB:
            sug = SUGGESTION_DB[pat.kind]
            sug_copy = Suggestion(
                pattern_kind=sug.pattern_kind,
                severity=pat.severity,
                title=sug.title,
                description=sug.description,
                savings_estimate=sug.savings_estimate,
                code_example=sug.code_example,
                location=pat.location,
            )
            suggestions.append(sug_copy)

    # Sort by severity
    severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    suggestions.sort(key=lambda s: severity_order.get(s.severity, 99))
    return suggestions
