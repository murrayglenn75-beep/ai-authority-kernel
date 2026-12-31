import unittest

from aak.impact_graph import DependencyGraph, InvalidDependencyGraph


class DependencyImpactTests(unittest.TestCase):
    def test_transitive_inference_and_provenance(self):
        graph = DependencyGraph([
            ("AuthService", "TokenValidator"),
            ("TokenValidator", "UserDB"),
            ("Dashboard", "AuthService"),
        ])
        result = graph.impact_of("UserDB")
        self.assertEqual(result.affected, ("AuthService", "Dashboard", "TokenValidator"))
        self.assertIn(("AuthService", "TokenValidator", "UserDB"), result.paths)
        self.assertIn(("Dashboard", "AuthService", "TokenValidator", "UserDB"), result.paths)

    def test_cycle_is_finite_and_stable(self):
        graph = DependencyGraph([("A", "B"), ("B", "C"), ("C", "A")])
        self.assertEqual(graph.impact_of("C").affected, ("A", "B"))
        self.assertEqual(graph.impact_of("C"), graph.impact_of("C"))

    def test_unknown_node_fails_closed(self):
        graph = DependencyGraph([("A", "B")])
        with self.assertRaisesRegex(InvalidDependencyGraph, "unknown_target"):
            graph.impact_of("production-db")

    def test_bad_edges_are_denied(self):
        for edges in ([("A", "A")], [("A", "")], [["A", "B"]], [("A", 12)]):
            with self.subTest(edges=edges):
                with self.assertRaises(InvalidDependencyGraph):
                    DependencyGraph(edges)

    def test_duplicate_edges_do_not_duplicate_impacts(self):
        graph = DependencyGraph([("A", "B"), ("A", "B")])
        self.assertEqual(graph.impact_of("B").affected, ("A",))


if __name__ == "__main__":
    unittest.main()
