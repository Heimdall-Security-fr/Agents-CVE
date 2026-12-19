"""mini_agent.py tourne avec le Python du système : 3.8 sur Ubuntu 20.04, 3.9 sur
Debian 11, 3.7+ ailleurs. Une construction plus récente le fait planter au
démarrage — c'est arrivé avec des annotations « X | None » et « list[str] »,
évaluées au chargement du module. Ce test refuse ces constructions."""
import ast
import os
import unittest

SOURCE = os.path.join(os.path.dirname(__file__), "..", "mini_agent.py")
NEW_STR_METHODS = {"removeprefix", "removesuffix"}          # Python 3.9


class LinuxAgentPython37Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(SOURCE, encoding="utf-8") as f:
            cls.tree = ast.parse(f.read())

    def test_annotations_are_not_evaluated_at_import(self):
        """Avec « from __future__ import annotations », « X | None » et « list[str] »
        ne sont plus évalués : sans lui, l'agent plante avant Python 3.10."""
        futures = {a.name for n in self.tree.body if isinstance(n, ast.ImportFrom)
                   and n.module == "__future__" for a in n.names}
        self.assertIn("annotations", futures)

    def test_no_python38_plus_syntax_or_methods(self):
        problems = []
        for node in ast.walk(self.tree):
            if isinstance(node, ast.NamedExpr):
                problems.append(f"ligne {node.lineno} : opérateur « := » (Python 3.8)")
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.args.posonlyargs:
                problems.append(f"ligne {node.lineno} : paramètres positionnels seuls « / » (Python 3.8)")
            if isinstance(node, ast.Attribute) and node.attr in NEW_STR_METHODS:
                problems.append(f"ligne {node.lineno} : .{node.attr}() (Python 3.9)")
            if type(node).__name__ == "Match":
                problems.append(f"ligne {node.lineno} : « match » (Python 3.10)")
            # « dict | dict » hors annotation : évalué à l'exécution (Python 3.9)
        self.assertEqual(problems, [])


if __name__ == "__main__":
    unittest.main()
