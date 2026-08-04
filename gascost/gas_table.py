"""Complete EVM opcode gas cost mapping per Yellow Paper / EIP-1559 / EIP-2929."""

from typing import Optional

# Base gas costs for all EVM opcodes (Istanbul + Berlin + London)
# Format: opcode_number -> (name, base_gas)
OPCODE_TABLE: dict[int, tuple[str, int]] = {
    0x00: ("STOP", 0),
    0x01: ("ADD", 3),
    0x02: ("MUL", 5),
    0x03: ("SUB", 3),
    0x04: ("DIV", 5),
    0x05: ("SDIV", 5),
    0x06: ("MOD", 5),
    0x07: ("SMOD", 5),
    0x08: ("ADDMOD", 8),
    0x09: ("MULMOD", 8),
    0x0A: ("EXP", 10),
    0x0B: ("SIGNEXTEND", 5),
    # 0x0C-0x0F: invalid
    0x10: ("LT", 3),
    0x11: ("GT", 3),
    0x12: ("SLT", 3),
    0x13: ("SGT", 3),
    0x14: ("EQ", 3),
    0x15: ("ISZERO", 3),
    0x16: ("AND", 3),
    0x17: ("OR", 3),
    0x18: ("XOR", 3),
    0x19: ("NOT", 3),
    0x1A: ("BYTE", 3),
    0x1B: ("SHL", 3),
    0x1C: ("SHR", 3),
    0x1D: ("SAR", 3),
    # 0x1E-0x1F: invalid
    0x20: ("SHA3", 30),
    # 0x21-0x2F: invalid
    0x30: ("ADDRESS", 2),
    0x31: ("BALANCE", 100),  # EIP-2929: cold 2600, warm 100
    0x32: ("ORIGIN", 2),
    0x33: ("CALLER", 2),
    0x34: ("CALLVALUE", 2),
    0x35: ("CALLDATALOAD", 3),
    0x36: ("CALLDATASIZE", 2),
    0x37: ("CALLDATACOPY", 3),
    0x38: ("CODESIZE", 2),
    0x39: ("CODECOPY", 3),
    0x3A: ("GASPRICE", 2),
    0x3B: ("EXTCODESIZE", 100),  # EIP-2929: cold 2600, warm 100
    0x3C: ("EXTCODECOPY", 100),  # EIP-2929: cold 2600, warm 100
    0x3D: ("RETURNDATASIZE", 2),
    0x3E: ("RETURNDATACOPY", 3),
    0x3F: ("EXTCODEHASH", 100),  # EIP-2929: cold 2600, warm 100
    0x40: ("BLOCKHASH", 20),
    0x41: ("COINBASE", 2),
    0x42: ("TIMESTAMP", 2),
    0x43: ("NUMBER", 2),
    0x44: ("DIFFICULTY", 2),
    0x45: ("GASLIMIT", 2),
    0x46: ("CHAINID", 2),
    0x47: ("SELFBALANCE", 5),
    0x48: ("BASEFEE", 2),
    0x49: ("BLOBHASH", 3),
    0x4A: ("BLOBBASEFEE", 2),
    # 0x4B-0x4F: invalid
    0x50: ("POP", 2),
    0x51: ("MLOAD", 3),
    0x52: ("MSTORE", 3),
    0x53: ("MSTORE8", 3),
    0x54: ("SLOAD", 100),  # EIP-2929: cold 2100, warm 100
    0x55: ("SSTORE", 100),  # dynamic: 20000/5000/2900 base
    0x56: ("JUMP", 8),
    0x57: ("JUMPI", 10),
    0x58: ("PC", 2),
    0x59: ("MSIZE", 2),
    0x5A: ("GAS", 2),
    0x5B: ("JUMPDEST", 1),
    0x5C: ("TLOAD", 100),
    0x5D: ("TSTORE", 100),
    # 0x5E: invalid
    0x5F: ("PUSH0", 2),
}
# PUSH1-PUSH32
for i in range(1, 33):
    OPCODE_TABLE[0x5F + i] = (f"PUSH{i}", 3)
# DUP1-DUP16
for i in range(1, 17):
    OPCODE_TABLE[0x7F + i] = (f"DUP{i}", 3)
# SWAP1-SWAP16
for i in range(1, 17):
    OPCODE_TABLE[0x8F + i] = (f"SWAP{i}", 3)
# LOG0-LOG4
for i in range(5):
    OPCODE_TABLE[0xA0 + i] = (f"LOG{i}", 375 + 375 * i)  # 375 base + 375/topic
# 0xA5-0xEF: invalid/unallocated
# 0xF0-0xFF: system
OPCODE_TABLE[0xF0] = ("CREATE", 32000)
OPCODE_TABLE[0xF1] = ("CALL", 100)  # dynamic, EIP-2929
OPCODE_TABLE[0xF2] = ("CALLCODE", 100)
OPCODE_TABLE[0xF3] = ("RETURN", 0)
OPCODE_TABLE[0xF4] = ("DELEGATECALL", 100)  # dynamic, EIP-2929
OPCODE_TABLE[0xF5] = ("CREATE2", 32000)
OPCODE_TABLE[0xFA] = ("STATICCALL", 100)  # dynamic, EIP-2929
OPCODE_TABLE[0xFD] = ("REVERT", 0)
OPCODE_TABLE[0xFE] = ("INVALID", 0)
OPCODE_TABLE[0xFF] = ("SELFDESTRUCT", 5000)  # EIP-2929: cold 26000


def get_opcode_info(opcode: int) -> tuple[str, int]:
    """Return (name, base_gas) for opcode."""
    if opcode in OPCODE_TABLE:
        return OPCODE_TABLE[opcode]
    return (f"INVALID(0x{opcode:02x})", 0)


def sstore_cost(current: int, new: int, original: int) -> tuple[int, int]:
    """
    SSTORE cost per EIP-2200 / EIP-3529.
    Returns (gas_cost, gas_refund).
    """
    if current == new:
        return (100, 0)  # warm access only
    if current == original:
        if original == 0:
            return (20000, 0)  # zero -> nonzero
        if new == 0:
            return (2900, 4800)  # nonzero -> zero, refund
        return (2900, 0)  # nonzero -> nonzero
    # current != original (already dirty)
    if original != 0:
        if current == 0:
            # Was zeroed, now setting again -> undo refund
            return (100, -4800)
        if new == 0:
            return (100, 4800)
    else:
        if new == 0:
            return (100, 4800)
    return (100, 0)


def sload_cost(cold: bool) -> int:
    """SLOAD cost per EIP-2929."""
    return 2100 if cold else 100


def call_cost(cold: bool, value: int = 0, to: Optional[int] = None) -> int:
    """CALL gas cost per EIP-2929."""
    base = 2600 if cold else 100
    if value != 0:
        base += 9000  # value transfer
    return base


def memory_cost(word_count: int) -> int:
    """Memory expansion cost: 3*w + w^2/512."""
    if word_count == 0:
        return 0
    return 3 * word_count + (word_count * word_count) // 512


def sha3_cost(size: int) -> int:
    """SHA3/KECCAK256 cost: 30 base + 6 per word."""
    words = (size + 31) // 32
    return 30 + 6 * words


def exp_cost(exponent_bytes: int) -> int:
    """EXP cost: 10 base + 50 per byte of exponent."""
    return 10 + 50 * exponent_bytes


def log_cost(topics: int, size: int) -> int:
    """LOG cost: 375 + 375*topics + 8*size."""
    return 375 + 375 * topics + 8 * size


def copy_cost(size: int) -> int:
    """Per-byte copy cost (CALLDATACOPY, CODECOPY, RETURNDATACOPY)."""
    return 3 + 3 * ((size + 31) // 32)
