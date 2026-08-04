"""EVM bytecode disassembler. Parses raw bytecode hex into (offset, opcode, operand) tuples."""

from dataclasses import dataclass, field
from .gas_table import get_opcode_info


@dataclass
class Instruction:
    offset: int
    opcode: int
    name: str
    operand: bytes  # raw operand bytes (empty for non-PUSH)
    gas: int  # base gas cost
    operand_hex: str = ""

    def __post_init__(self):
        if self.operand:
            self.operand_hex = self.operand.hex()

    @property
    def is_push(self) -> bool:
        return 0x5F <= self.opcode <= 0x7F  # PUSH0..PUSH32

    @property
    def push_size(self) -> int:
        if self.opcode == 0x5F:
            return 0
        if 0x60 <= self.opcode <= 0x7F:
            return self.opcode - 0x5F
        return 0

    @property
    def operand_value(self) -> int:
        if not self.operand:
            return 0
        return int.from_bytes(self.operand, "big")

    def __repr__(self):
        if self.operand_hex:
            return f"[{self.offset:4d}] {self.name} 0x{self.operand_hex} ({self.gas} gas)"
        return f"[{self.offset:4d}] {self.name} ({self.gas} gas)"


@dataclass
class DisassemblyResult:
    instructions: list[Instruction]
    jumpdests: set[int] = field(default_factory=set)
    selectors: dict[str, int] = field(default_factory=dict)  # selector -> offset
    raw_bytes: bytes = b""
    errors: list[str] = field(default_factory=list)


def disassemble(bytecode_hex: str) -> DisassemblyResult:
    """
    Disassemble EVM bytecode hex string into instructions.
    Handles PUSH0-PUSH32 with variable-length operands.
    Tracks JUMPDEST targets and function selectors.
    """
    # Strip 0x prefix, whitespace
    hex_str = bytecode_hex.strip().replace(" ", "").replace("\n", "")
    if hex_str.startswith("0x"):
        hex_str = hex_str[2:]
    if len(hex_str) % 2 != 0:
        hex_str = "0" + hex_str

    try:
        raw = bytes.fromhex(hex_str)
    except ValueError as e:
        return DisassemblyResult(instructions=[], errors=[f"Invalid hex: {e}"])

    instructions = []
    jumpdests = set()
    selectors: dict[str, int] = {}
    i = 0
    length = len(raw)

    while i < length:
        op = raw[i]
        name, gas = get_opcode_info(op)
        operand = b""
        push_size = 0

        # Determine operand size
        if op == 0x5F:  # PUSH0
            push_size = 0
        elif 0x60 <= op <= 0x7F:  # PUSH1..PUSH32
            push_size = op - 0x5F
        elif op == 0x5B:  # JUMPDEST
            jumpdests.add(i)

        # Read operand bytes
        if push_size > 0:
            start = i + 1
            end = start + push_size
            if end > length:
                # Truncated operand
                operand = raw[start:]
                instructions.append(Instruction(i, op, name, operand, gas))
                break
            operand = raw[start:end]
            instructions.append(Instruction(i, op, name, operand, gas))
            i = end
        else:
            instructions.append(Instruction(i, op, name, operand, gas))
            i += 1

    # Detect function selectors: PUSH4 <selector> followed by EQ + JUMPI
    # Typical pattern: PUSH4 0x<sel> EQ PUSH2 <offset> JUMPI
    for idx, inst in enumerate(instructions):
        if inst.opcode == 0x63 and inst.push_size == 4:  # PUSH4
            sel = inst.operand_hex
            if len(sel) == 8:  # 4 bytes = 8 hex chars
                # Check if followed by EQ (0x14)
                if idx + 1 < len(instructions) and instructions[idx + 1].opcode == 0x14:
                    selectors["0x" + sel] = inst.offset

    return DisassemblyResult(
        instructions=instructions,
        jumpdests=jumpdests,
        selectors=selectors,
        raw_bytes=raw,
    )


def disassemble_file(path: str) -> DisassemblyResult:
    """Read bytecode from file (hex or .bin) and disassemble."""
    with open(path, "r") as f:
        content = f.read().strip()
    # Try to extract bytecode from JSON (solc output)
    if content.startswith("{"):
        import json
        data = json.loads(content)
        if "bytecode" in data:
            content = data["bytecode"]
        elif "object" in data:
            content = data["object"]
    return disassemble(content)
