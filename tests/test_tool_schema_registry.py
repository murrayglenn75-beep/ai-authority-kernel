"""Independent tests for schema approval invalidation."""
import math
import unittest

from aak.tool_schema_registry import ToolSchemaRegistry, schema_digest


class SchemaApprovalTests(unittest.TestCase):
    def setUp(self):
        self.registry = ToolSchemaRegistry()
        self.schema = {"type": "object", "properties": {"x": {"type": "string"}}}

    def test_digest_is_key_order_independent(self):
        self.assertEqual(schema_digest({"a": 1, "b": 2}), schema_digest({"b": 2, "a": 1}))

    def test_denies_until_approved(self):
        digest = self.registry.register("read", self.schema)
        self.assertFalse(self.registry.permitted("alice", "read", digest))
        with self.assertRaises(PermissionError):
            self.registry.require_approved("alice", "read", digest)

    def test_scoped_to_principal(self):
        digest = self.registry.register("read", self.schema)
        self.registry.approve("alice", "read", digest)
        self.assertTrue(self.registry.permitted("alice", "read", digest))
        self.assertFalse(self.registry.permitted("bob", "read", digest))

    def test_changes_revoke_approval(self):
        old = self.registry.register("read", self.schema)
        self.registry.approve("alice", "read", old)
        new = self.registry.register("read", {"type": "object", "additionalProperties": True})
        self.assertFalse(self.registry.permitted("alice", "read", old))
        self.assertFalse(self.registry.permitted("alice", "read", new))
        with self.assertRaises(PermissionError):
            self.registry.approve("alice", "read", old)

    def test_reverting_digest_still_requires_approval(self):
        original = self.registry.register("read", self.schema)
        self.registry.approve("alice", "read", original)
        self.registry.register("read", {"type": "array"})
        self.registry.register("read", self.schema)
        self.assertFalse(self.registry.permitted("alice", "read", original))

    def test_mismatched_hash_fails_closed(self):
        digest = self.registry.register("read", self.schema)
        self.registry.approve("alice", "read", digest)
        self.assertFalse(self.registry.permitted("alice", "read", "0" * 64))

    def test_invalid_non_json_schema_rejected(self):
        with self.assertRaises(ValueError):
            schema_digest({"nan": math.nan})

    def test_unknown_tool_and_empty_principal_rejected(self):
        with self.assertRaises(PermissionError):
            self.registry.approve("alice", "unknown", "bad")
        digest = self.registry.register("read", self.schema)
        with self.assertRaises(ValueError):
            self.registry.approve("", "read", digest)


if __name__ == "__main__":
    unittest.main()
