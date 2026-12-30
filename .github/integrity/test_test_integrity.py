import unittest
from test_integrity import inspect_diff

class GateTests(unittest.TestCase):
    def test_source_change(self): self.assertEqual(inspect_diff("diff --git a/app.py b/app.py\n+hello"), [])
    def test_deleted_test(self): self.assertTrue(inspect_diff("diff --git a/tests/test_a.py b/tests/test_a.py\ndeleted file mode 100644"))
    def test_removed_assert(self): self.assertTrue(inspect_diff("diff --git a/tests/test_a.py b/tests/test_a.py\n-assert x == 1"))
    def test_added_skip(self): self.assertTrue(inspect_diff("diff --git a/tests/x.test.ts b/tests/x.test.ts\n+test.skip('x',()=>{})"))
    def test_replacement(self): self.assertEqual(inspect_diff("diff --git a/tests/test_a.py b/tests/test_a.py\n-assert x == 1\n+assert x == 2"), [])
    def test_only(self): self.assertTrue(inspect_diff("diff --git a/tests/x.spec.js b/tests/x.spec.js\n+it.only('x',()=>{})"))
