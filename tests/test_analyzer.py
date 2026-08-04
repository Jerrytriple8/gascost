"""Tests for gas analyzer."""

import unittest
from gascost.analyzer import analyze_bytecode


class TestAnalyzer(unittest.TestCase):

    def test_simple_bytecode(self):
        # PUSH1 0x01 PUSH1 0x00 MSTORE STOP
        bytecode = "600160005200"
        result = analyze_bytecode(bytecode)
        self.assertGreater(result.total_instructions, 0)
        self.assertGreater(result.total_base_gas, 0)

    def test_opcode_breakdown(self):
        bytecode = "600160010100"  # PUSH1 1, PUSH1 1, ADD, STOP
        result = analyze_bytecode(bytecode)
        names = [s.name for s in result.opcode_breakdown]
        self.assertIn("PUSH1", names)
        self.assertIn("ADD", names)
        self.assertIn("STOP", names)

    def test_function_selector_analysis(self):
        # PUSH4 selector, EQ, PUSH2, JUMPI, then some ops, JUMPDEST
        bytecode = "63a9059cbb14610010576001005b6001"
        result = analyze_bytecode(bytecode)
        self.assertGreaterEqual(len(result.functions), 1)
        self.assertEqual(result.functions[0].selector, "0xa9059cbb")

    def test_storage_cost_estimation(self):
        # SLOAD after PUSH (slot 0)
        bytecode = "60005400"  # PUSH1 0, SLOAD, STOP
        result = analyze_bytecode(bytecode)
        self.assertGreater(result.cold_storage_accesses, 0)

    def test_selector_filter(self):
        bytecode = "63a9059cbb146100105763dd62ed3e1461002057005b6001005b600200"
        result = analyze_bytecode(bytecode, selector_filter="0xa9059cbb")
        for func in result.functions:
            self.assertEqual(func.selector, "0xa9059cbb")

    def test_empty_bytecode(self):
        result = analyze_bytecode("")
        self.assertEqual(result.total_instructions, 0)

    def test_pattern_detection_sstore_loop(self):
        # JUMPDEST, PUSH1 val, PUSH1 slot, SSTORE, PUSH1 0, PUSH1 0, JUMP
        bytecode = "5b60ff6000556000600056"
        result = analyze_bytecode(bytecode)
        # Should detect SSTORE near JUMPDEST
        pattern_kinds = [p.kind for p in result.patterns]
        self.assertIn("sstore_in_loop", pattern_kinds)

    def test_full_contract_bytecode(self):
        # Minimal Solidity runtime bytecode (just returns nothing)
        # 6080 6040 52 = PUSH1 0x80, PUSH1 0x40, MSTORE
        bytecode = "6080604052600080fd"
        result = analyze_bytecode(bytecode)
        self.assertGreater(result.total_instructions, 0)

    def test_multiple_selectors(self):
        # Two function selectors
        bytecode = (
            "63123456781461001057"  # PUSH4 0x12345678, EQ, PUSH2, JUMPI
            "63abcdef011461002057"  # PUSH4 0xabcdef01, EQ, PUSH2, JUMPI
            "00"                    # STOP
            "5b600100"              # JUMPDEST, PUSH1 1, STOP
            "5b600200"              # JUMPDEST, PUSH1 2, STOP
        )
        result = analyze_bytecode(bytecode)
        self.assertEqual(len(result.functions), 2)


if __name__ == "__main__":
    unittest.main()
