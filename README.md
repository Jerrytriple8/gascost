# gascost

EVM gas cost estimator from bytecode analysis. Disassembles EVM bytecode, maps opcodes to gas costs per Yellow Paper / EIP-1559 / EIP-2929, detects expensive patterns, and suggests optimizations.

## Why Gas Estimation Matters

Every EVM operation costs gas. On Ethereum, gas = ETH = money. A function that costs 2M gas vs 200K gas is 10x more expensive to call. `gascost` analyzes compiled bytecode to:

- Show per-opcode gas breakdown
- Estimate cost per function selector
- Detect expensive patterns (SSTORE in loops, repeated SLOAD, external calls in loops)
- Suggest optimizations with code examples
- Model cold vs warm storage access (EIP-2929)

## Install

```bash
pip install .

# Or with dependencies:
pip install -r requirements.txt
```

## Usage

### Analyze a compiled contract

```bash
# From bytecode hex file
gascost analyze contract.bin

# From solc JSON output
gascost analyze contract.json

# From .sol file (requires solc in PATH)
gascost analyze contract.sol
```

### Analyze raw bytecode

```bash
gascost bytecode 608060405234801561001057600080fd5b50
```

### Batch analyze directory

```bash
gascost batch ./build/
```

### Get optimization suggestions

```bash
gascost suggest contract.sol
```

### Flags

- `--json` - Output as JSON
- `--verbose` / `-v` - Show per-function opcode breakdown
- `--selector 0x...` / `-s 0x...` - Filter to specific function selector

### Examples

```bash
# Full analysis with JSON output
gascost --json analyze contract.json

# Verbose analysis of specific function
gascost -v -s 0xa9059cbb analyze erc20.json

# Get suggestions in JSON
gascost --json suggest expensive.json
```

## Gas Cost Reference (Common Opcodes)

| Opcode | Name | Base Gas | Notes |
|--------|------|----------|-------|
| 0x00 | STOP | 0 | |
| 0x01 | ADD | 3 | |
| 0x02 | MUL | 5 | |
| 0x14 | EQ | 3 | |
| 0x15 | ISZERO | 3 | |
| 0x20 | SHA3 | 30 | +6/word |
| 0x35 | CALLDATALOAD | 3 | |
| 0x50 | POP | 2 | |
| 0x51 | MLOAD | 3 | |
| 0x52 | MSTORE | 3 | |
| 0x54 | SLOAD | 2100 | cold (EIP-2929); 100 warm |
| 0x55 | SSTORE | 20000 | zero→nonzero; 5000 nonzero→nonzero |
| 0x56 | JUMP | 8 | |
| 0x57 | JUMPI | 10 | |
| 0x5B | JUMPDEST | 1 | |
| 0x60-0x7F | PUSH1-32 | 3 | |
| 0x80-0x8F | DUP1-16 | 3 | |
| 0x90-0x9F | SWAP1-16 | 3 | |
| 0xA0-0xA4 | LOG0-4 | 375+375×topics | +8/byte |
| 0xF0 | CREATE | 32000 | |
| 0xF1 | CALL | 2600 | cold; 100 warm |
| 0xF5 | CREATE2 | 32000 | +6/word initcode |
| 0xFF | SELFDESTRUCT | 26000 | cold |

## How Function Selector Detection Works

Solidity function selectors are 4-byte hashes. The compiler generates dispatcher code:

```
PUSH4 0x<selector>   // 0x63 + 4 bytes
EQ                    // compare with calldata[0:4]
PUSH2 <offset>        // jump target
JUMPI                 // conditional jump
```

`gascost` scans for this PUSH4→EQ→JUMPI pattern and groups opcodes between selectors to estimate per-function gas usage.

## EIP-1559 / EIP-2929 Cost Model

### EIP-2929 (Berlin): Cold/Warm Access

First access to a storage address costs more ("cold"):
- **SLOAD cold**: 2,100 gas
- **SLOAD warm**: 100 gas
- **CALL cold**: 2,600 gas
- **CALL warm**: 100 gas

`gascost` tracks storage slot accesses and estimates cold vs warm costs.

### SSTORE Cost (EIP-2200 / EIP-3529)

| Transition | Cost | Refund |
|------------|------|--------|
| 0 → nonzero | 20,000 | - |
| nonzero → nonzero | 2,900 (cold) / 100 (warm) | - |
| nonzero → 0 | 2,900 (cold) / 100 (warm) | 4,800 |

## Example Output

```
┌──────────────── Gas Cost Analysis ────────────────┐
│ Total instructions: 127                            │
│ Total base gas: 3,847                              │
│ Cold storage accesses: 5 (10,500 gas)              │
│ Warm storage accesses: 2 (200 gas)                 │
│ Function selectors found: 3                        │
│ Patterns detected: 2                               │
└────────────────────────────────────────────────────┘

       Opcode Breakdown
  ┌────────────┬───────┬──────────┬──────────┐
  │ Opcode     │ Count │ Base Gas │  Subtotal│
  ├────────────┼───────┼──────────┼──────────┤
  │ PUSH1      │    34 │        3 │       102│
  │ MSTORE     │     4 │        3 │        12│
  │ SLOAD      │     5 │      100 │       500│
  │ SSTORE     │     3 │      100 │       300│
  └────────────┴───────┴──────────┴──────────┘
```

## Limitations

- **Static analysis only**: Cannot determine actual storage slot values (zero vs nonzero)
- **Approximation**: Per-function gas is estimated, not exact (depends on runtime state)
- **No symbolic execution**: Cannot trace control flow through complex jumps
- **Constructor not included**: Only analyzes runtime bytecode, not initcode
- **Dynamic costs approximate**: Memory expansion, call gas stipend not fully modeled
- **No Solidity source analysis**: Works on compiled bytecode only

## License

MIT
