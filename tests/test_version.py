"""Release metadata agrees with the installed package's reported version."""

import ast
from pathlib import Path
import re
import tomllib
import unittest

ROOT = Path(__file__).resolve().parents[1]


class ReleaseVersionTests(unittest.TestCase):
    def test_package_metadata_and_changelog_agree(self):
        project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
        module = ROOT / "src" / project["name"].replace("-", "_") / "__init__.py"
        tree = ast.parse(module.read_text(encoding="utf-8"))
        version = next(
            node.value.value
            for node in tree.body
            if isinstance(node, ast.Assign)
            and any(isinstance(target, ast.Name) and target.id == "__version__" for target in node.targets)
        )
        self.assertEqual(project["version"], version)
        heading = re.search(r"^## (\d+\.\d+\.\d+)\b", (ROOT / "CHANGELOG.md").read_text(encoding="utf-8"), re.M)
        self.assertIsNotNone(heading)
        self.assertEqual(version, heading.group(1))
