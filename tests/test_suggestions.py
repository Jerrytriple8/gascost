"""Tests for gas optimization suggestions."""

import unittest
from gascost.analyzer import analyze_bytecode
from gascost.suggestions import get_suggestions


class TestSuggestions(unittest.TestCase):

    def test_sstore_in_loop_suggestion(self):
        # JUMPDEST, PUSH1 val, PUSH1 slot, SSTORE, PUSH1 0, PUSH1 0, JUMP
        bytecode = "5b60ff6000556000600056"
        result = analyze_bytecode(bytecode)
        suggestions = get_suggestions(result)
        kinds = [s.pattern_kind for s in suggestions]
        self.assertIn("sstore_in_loop", kinds)

    def test_no_suggestions_clean_code(self):
        # Simple: PUSH1, ADD, STOP - no patterns
        bytecode = "600160020100"
        result = analyze_bytecode(bytecode)
        suggestions = get_suggestions(result)
        self.assertEqual(len(suggestions), 0)

    def test_suggestion_has_required_fields(self):
        bytecode = "5b60ff6000556000600056"
        result = analyze_bytecode(bytecode)
        suggestions = get_suggestions(result)
        for s in suggestions:
            self.assertTrue(s.title)
            self.assertTrue(s.description)
            self.assertTrue(s.savings_estimate)
            self.assertTrue(s.code_example)
            self.assertIn(s.severity, ("critical", "high", "medium", "low"))

    def test_suggestions_sorted_by_severity(self):
        bytecode = "5b60ff6000556000600056"
        result = analyze_bytecode(bytecode)
        suggestions = get_suggestions(result)
        severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        for i in range(len(suggestions) - 1):
            self.assertLessEqual(
                severity_order.get(suggestions[i].severity, 99),
                severity_order.get(suggestions[i + 1].severity, 99),
            )


if __name__ == "__main__":
    unittest.main()
