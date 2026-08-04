"""Core analysis engine. Analyzes EVM bytecode and estimates gas costs."""

from dataclasses import dataclass, field
from collections import Counter
from .disassembler import disassemble, Instruction, DisassemblyResult
from .gas_table import get_opcode_info, sstore_cost, sload_cost, call_cost


@dataclass
class OpcodeStat:
    name: str
    count: int
    base_gas: int
    subtotal: int


@dataclass
class Pattern:
    kind: str
    description: str
    severity: str  # "low", "medium", "high", "critical"
    location: int  # offset
    estimated_extra_gas: int


@dataclass
class FunctionAnalysis:
    selector: str
    offset: int
    instructions: list[Instruction]
    estimated_gas: int
    opcode_breakdown: list[OpcodeStat]
    patterns: list[Pattern] = field(default_factory=list)


@dataclass
class AnalysisResult:
    total_instructions: int
    total_base_gas: int
    opcode_breakdown: list[OpcodeStat]
    functions: list[FunctionAnalysis]
    patterns: list[Pattern]
    jumpdests: set[int]
    cold_storage_accesses: int = 0
    warm_storage_accesses: int = 0
    estimated_cold_gas: int = 0
    estimated_warm_gas: int = 0
    disassembly: DisassemblyResult = None


def _build_breakdown(instructions: list[Instruction]) -> list[OpcodeStat]:
    counter: dict[str, tuple[int, int]] = {}  # name -> (count, base_gas)
    for inst in instructions:
        if inst.name in counter:
            c, g = counter[inst.name]
            counter[inst.name] = (c + 1, g)
        else:
            counter[inst.name] = (1, inst.gas)
    stats = []
    for name, (count, gas) in sorted(counter.items(), key=lambda x: -(x[1][0] * x[1][1])):
        stats.append(OpcodeStat(name=name, count=count, base_gas=gas, subtotal=gas * count))
    return stats


def _detect_patterns(instructions: list[Instruction]) -> list[Pattern]:
    patterns = []
    # Detect SSTORE in loops: look for SSTORE after backward JUMP (loop back-edge)
    # Heuristic: JUMP to earlier offset followed by SSTORE nearby
    jumpdest_offsets = {inst.offset for inst in instructions if inst.opcode == 0x5B}

    for i, inst in enumerate(instructions):
        # SSTORE in potential loop: SSTORE preceded by JUMP/JUMPI that targets earlier code
        if inst.opcode == 0x55:  # SSTORE
            # Check if within ~10 instructions of a JUMPDEST (loop header)
            nearby_jumpdest = False
            for j in range(max(0, i - 15), min(len(instructions), i + 15)):
                if instructions[j].opcode == 0x5B:
                    nearby_jumpdest = True
                    break
            if nearby_jumpdest:
                patterns.append(Pattern(
                    kind="sstore_in_loop",
                    description="SSTORE near JUMPDEST - possible storage write in loop",
                    severity="high",
                    location=inst.offset,
                    estimated_extra_gas=20000,
                ))

        # Multiple SLOAD of same slot detection: DUP before SLOAD
        if inst.opcode == 0x54:  # SLOAD
            # Look back for recent SLOAD
            recent_sloads = sum(1 for j in range(max(0, i - 20), i) if instructions[j].opcode == 0x54)
            if recent_sloads >= 2:
                patterns.append(Pattern(
                    kind="repeated_sload",
                    description="Multiple SLOAD detected - consider caching in memory",
                    severity="medium",
                    location=inst.offset,
                    estimated_extra_gas=2100 * recent_sloads,
                ))

        # Excessive LOG: >4 LOG operations in sequence
        if 0xA0 <= inst.opcode <= 0xA4:
            nearby_logs = 0
            for j in range(max(0, i - 30), min(len(instructions), i + 30)):
                if 0xA0 <= instructions[j].opcode <= 0xA4:
                    nearby_logs += 1
            if nearby_logs > 4:
                patterns.append(Pattern(
                    kind="excessive_logging",
                    description=f"{nearby_logs} LOG operations in proximity - consider event splitting",
                    severity="low",
                    location=inst.offset,
                    estimated_extra_gas=375 * nearby_logs,
                ))

        # CALL in loop
        if inst.opcode in (0xF1, 0xF2, 0xF4, 0xFA):  # CALL/CALLCODE/DELEGATECALL/STATICCALL
            nearby_jumpdest = False
            for j in range(max(0, i - 15), min(len(instructions), i + 15)):
                if instructions[j].opcode == 0x5B:
                    nearby_jumpdest = True
                    break
            if nearby_jumpdest:
                patterns.append(Pattern(
                    kind="call_in_loop",
                    description=f"{inst.name} near loop header - external call in loop detected",
                    severity="critical",
                    location=inst.offset,
                    estimated_extra_gas=2600,
                ))

        # Memory growth: MSTORE/MLOAD with large offsets
        if inst.opcode in (0x51, 0x52):  # MLOAD/MSTORE
            # Check if a large PUSH precedes it
            if i > 0 and instructions[i - 1].is_push:
                val = instructions[i - 1].operand_value
                if val > 1024:
                    patterns.append(Pattern(
                        kind="large_memory_access",
                        description=f"Memory access at offset {val} - consider using calldata",
                        severity="medium",
                        location=inst.offset,
                        estimated_extra_gas=0,
                    ))

    # Deduplicate by (kind, location)
    seen = set()
    unique = []
    for p in patterns:
        key = (p.kind, p.location)
        if key not in seen:
            seen.add(key)
            unique.append(p)
    return unique


def _estimate_storage_costs(instructions: list[Instruction]) -> tuple[int, int, int, int]:
    """Estimate cold vs warm storage costs. Returns (cold_count, warm_count, cold_gas, warm_gas)."""
    seen_slots: set[int] = set()
    cold_count = 0
    warm_count = 0
    cold_gas = 0
    warm_gas = 0

    for i, inst in enumerate(instructions):
        if inst.opcode in (0x54, 0x55):  # SLOAD/SSTORE
            # Use operand from prior PUSH as slot heuristic
            slot_hash = None
            if i > 0 and instructions[i - 1].is_push:
                slot_hash = instructions[i - 1].operand_value

            if slot_hash is not None and slot_hash in seen_slots:
                warm_count += 1
                if inst.opcode == 0x54:
                    warm_gas += 100  # warm SLOAD
                else:
                    warm_gas += 5000  # warm SSTORE (nonzero->nonzero estimate)
            else:
                cold_count += 1
                if inst.opcode == 0x54:
                    cold_gas += 2100  # cold SLOAD
                else:
                    cold_gas += 22100  # cold SSTORE (20000 + 2100 cold access)
                if slot_hash is not None:
                    seen_slots.add(slot_hash)

    return cold_count, warm_count, cold_gas, warm_gas


def analyze_bytecode(hex_string: str, selector_filter: str = None) -> AnalysisResult:
    """
    Analyze EVM bytecode hex string.
    Returns AnalysisResult with gas estimates, opcode breakdown, function selectors, patterns.
    """
    disasm = disassemble(hex_string)
    if disasm.errors:
        return AnalysisResult(
            total_instructions=0, total_base_gas=0,
            opcode_breakdown=[], functions=[], patterns=[],
            jumpdests=set(), disassembly=disasm,
        )

    instructions = disasm.instructions
    breakdown = _build_breakdown(instructions)
    total_gas = sum(s.subtotal for s in breakdown)
    patterns = _detect_patterns(instructions)
    cold_count, warm_count, cold_gas, warm_gas = _estimate_storage_costs(instructions)

    # Group by function selector
    functions = []
    sel_offsets = sorted(disasm.selectors.items(), key=lambda x: x[1])

    if sel_offsets:
        for idx, (sel, offset) in enumerate(sel_offsets):
            if selector_filter and sel.lower() != selector_filter.lower():
                continue

            # Determine instruction range: from selector push to next selector or end
            end_offset = len(instructions)
            if idx + 1 < len(sel_offsets):
                next_offset = sel_offsets[idx + 1][1]
                for j, inst in enumerate(instructions):
                    if inst.offset >= next_offset:
                        end_offset = j
                        break

            # Find start index
            start_idx = 0
            for j, inst in enumerate(instructions):
                if inst.offset == offset:
                    start_idx = j
                    break

            func_instrs = instructions[start_idx:end_offset]
            func_breakdown = _build_breakdown(func_instrs)
            func_gas = sum(s.subtotal for s in func_breakdown)
            func_patterns = _detect_patterns(func_instrs)

            functions.append(FunctionAnalysis(
                selector=sel,
                offset=offset,
                instructions=func_instrs,
                estimated_gas=func_gas,
                opcode_breakdown=func_breakdown,
                patterns=func_patterns,
            ))

    return AnalysisResult(
        total_instructions=len(instructions),
        total_base_gas=total_gas,
        opcode_breakdown=breakdown,
        functions=functions,
        patterns=patterns,
        jumpdests=disasm.jumpdests,
        cold_storage_accesses=cold_count,
        warm_storage_accesses=warm_count,
        estimated_cold_gas=cold_gas,
        estimated_warm_gas=warm_gas,
        disassembly=disasm,
    )
