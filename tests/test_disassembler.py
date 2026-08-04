"""Tests for EVM disassembler."""

import unittest
from gascost.disassembler import disassemble, Instruction


class TestDisassembler(unittest.TestCase):

    def test_stop(self):
        result = disassemble("00")
        self.assertEqual(len(result.instructions), 1)
        self.assertEqual(result.instructions[0].name, "STOP")
        self.assertEqual(result.instructions[0].offset, 0)

    def test_push1(self):
        # PUSH1 0x42
        result = disassemble("6042")
        self.assertEqual(len(result.instructions), 1)
        inst = result.instructions[0]
        self.assertEqual(inst.name, "PUSH1")
        self.assertEqual(inst.operand_value, 0x42)
        self.assertEqual(inst.push_size, 1)

    def test_push2(self):
        # PUSH2 0x1234
        result = disassemble("611234")
        self.assertEqual(len(result.instructions), 1)
        inst = result.instructions[0]
        self.assertEqual(inst.name, "PUSH2")
        self.assertEqual(inst.operand_value, 0x1234)

    def test_push4_selector(self):
        # PUSH4 0xa9059cbb (transfer selector)
        result = disassemble("63a9059cbb")
        self.assertEqual(len(result.instructions), 1)
        inst = result.instructions[0]
        self.assertEqual(inst.name, "PUSH4")
        self.assertEqual(inst.operand_value, 0xA9059CBB)

    def test_push32(self):
        # PUSH32 with 32 bytes
        hex_str = "7f" + "aa" * 32
        result = disassemble(hex_str)
        self.assertEqual(len(result.instructions), 1)
        inst = result.instructions[0]
        self.assertEqual(inst.name, "PUSH32")
        self.assertEqual(inst.push_size, 32)

    def test_push0(self):
        result = disassemble("5f")
        self.assertEqual(len(result.instructions), 1)
        self.assertEqual(result.instructions[0].name, "PUSH0")

    def test_jumpdest_tracking(self):
        # JUMPDEST at offset 0, then ADD
        result = disassemble("5b01")
        self.assertIn(0, result.jumpdests)
        self.assertEqual(result.instructions[1].name, "ADD")

    def test_function_selector_detection(self):
        # PUSH4 selector, EQ, PUSH2, JUMPI
        bytecode = "63a9059cbb"  # PUSH4 0xa9059cbb
        bytecode += "14"          # EQ
        bytecode += "610010"      # PUSH2 0x0010
        bytecode += "57"          # JUMPI
        result = disassemble(bytecode)
        self.assertIn("0xa9059cbb", result.selectors)

    def test_complex_bytecode(self):
        # Simple: PUSH1 0x80 PUSH1 0x40 MSTORE CALLVALUE DUP1 ISZERO PUSH2 <dest> JUMPI
        bytecode = "608060405234801561001057600080fd5b"
        result = disassemble(bytecode)
        self.assertGreater(len(result.instructions), 5)
        names = [i.name for i in result.instructions]
        self.assertIn("PUSH1", names)
        self.assertIn("MSTORE", names)
        self.assertIn("CALLVALUE", names)

    def test_dup_swap(self):
        bytecode = "80"  # DUP1
        result = disassemble(bytecode)
        self.assertEqual(result.instructions[0].name, "DUP1")

        bytecode = "90"  # SWAP1
        result = disassemble(bytecode)
        self.assertEqual(result.instructions[0].name, "SWAP1")

    def test_log_opcodes(self):
        bytecode = "a0"  # LOG0
        result = disassemble(bytecode)
        self.assertEqual(result.instructions[0].name, "LOG0")

        bytecode = "a4"  # LOG4
        result = disassemble(bytecode)
        self.assertEqual(result.instructions[0].name, "LOG4")

    def test_system_opcodes(self):
        result = disassemble("f0")
        self.assertEqual(result.instructions[0].name, "CREATE")

        result = disassemble("f1")
        self.assertEqual(result.instructions[0].name, "CALL")

        result = disassemble("fa")
        self.assertEqual(result.instructions[0].name, "STATICCALL")

        result = disassemble("fd")
        self.assertEqual(result.instructions[0].name, "REVERT")

    def test_empty_bytecode(self):
        result = disassemble("")
        self.assertEqual(len(result.instructions), 0)

    def test_0x_prefix(self):
        result = disassemble("0x6042")
        self.assertEqual(len(result.instructions), 1)
        self.assertEqual(result.instructions[0].name, "PUSH1")

    def test_instruction_repr(self):
        inst = Instruction(0, 0x60, "PUSH1", bytes.fromhex("42"), 3)
        self.assertIn("PUSH1", repr(inst))
        self.assertIn("0x42", repr(inst))


if __name__ == "__main__":
    unittest.main()
