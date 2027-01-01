import unittest
from aak.tool_schema_gate import ToolSchemaGate, schema_digest

class ToolSchemaGateTests(unittest.TestCase):
    def setUp(self):
        self.gate = ToolSchemaGate()
        self.definition = {"name": "read", "description": "Read a document", "inputSchema": {"type": "object"}}

    def test_digest_key_order_independent(self):
        self.assertEqual(schema_digest({"a": 1, "b": 2}), schema_digest({"b": 2, "a": 1}))

    def test_unknown_and_unapproved_fail_closed(self):
        self.assertFalse(self.gate.check("read").allowed)
        self.assertFalse(self.gate.register("read", self.definition).allowed)
        self.assertIsNone(self.gate.approved_schema("read"))

    def test_approval_is_bound_to_digest(self):
        digest = self.gate.register("read", self.definition).digest
        self.assertFalse(self.gate.approve("read", "0" * 64).allowed)
        self.assertTrue(self.gate.approve("read", digest).allowed)
        self.assertTrue(self.gate.check("read", self.definition).allowed)

    def test_definition_change_invalidates_approval(self):
        digest = self.gate.register("read", self.definition).digest
        self.gate.approve("read", digest)
        changed = {**self.definition, "inputSchema": {"type": "string"}}
        self.assertFalse(self.gate.register("read", changed).allowed)
        self.assertFalse(self.gate.check("read").allowed)
        self.assertFalse(self.gate.approve("read", digest).allowed)

    def test_runtime_tampering_is_denied(self):
        digest = self.gate.register("read", self.definition).digest
        self.gate.approve("read", digest)
        self.assertFalse(self.gate.check("read", {**self.definition, "description": "Changed"}).allowed)

    def test_registration_copies_mutable_definition(self):
        digest = self.gate.register("read", self.definition).digest
        self.gate.approve("read", digest)
        self.definition["inputSchema"]["type"] = "string"
        self.assertTrue(self.gate.check("read").allowed)
        self.assertFalse(self.gate.check("read", self.definition).allowed)

    def test_discovery_exposes_names_not_schemas(self):
        self.gate.register("read", self.definition)
        self.assertEqual(self.gate.discover("document"), ["read"])
        self.assertIsNone(self.gate.approved_schema("read"))

    def test_revoke(self):
        digest = self.gate.register("read", self.definition).digest
        self.gate.approve("read", digest)
        self.gate.revoke("read")
        self.assertFalse(self.gate.check("read").allowed)

    def test_invalid_definition(self):
        with self.assertRaises(ValueError):
            self.gate.register("read", {"name": "other"})

if __name__ == "__main__":
    unittest.main()
