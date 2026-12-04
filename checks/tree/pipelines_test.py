# SPDX-FileCopyrightText: 2026 Yifei Sun
# SPDX-License-Identifier: FSL-1.1-ALv2

import os
import subprocess
import tempfile
import unittest
from pathlib import Path


SCRIPT = Path(__file__).with_name("default.nix").read_text().split("    cd tree\n", 1)[1].split(
    "    taplo format --check", 1
)[0]


class TreePipelinesTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.tree = Path(self.tmp.name)
        self.bin = self.tree / "bin"
        self.bin.mkdir()
        for name in ("deno", "templ", "nixfmt"):
            self.stub(name, "exit 0\n")
        (self.tree / "valid.go").write_text("package fixture\n")
        for index in range(16):
            (self.tree / f"file{index}.nix").write_text("{}\n")

    def stub(self, name, body):
        path = self.bin / name
        path.write_text("#!/bin/sh\n" + body)
        path.chmod(0o755)

    def check(self):
        env = os.environ.copy()
        env["PATH"] = str(self.bin) + os.pathsep + env["PATH"]
        return subprocess.run(
            ["bash", "-e", "-c", SCRIPT],
            cwd=self.tree,
            env=env,
            capture_output=True,
            text=True,
        )

    def test_unparseable_go_fails(self):
        clean = self.check()
        self.assertEqual(clean.returncode, 0, clean.stderr)
        (self.tree / "invalid.go").write_text("package fixture\nfunc {\n")
        result = self.check()
        self.assertIn("invalid.go", result.stderr)
        self.assertNotEqual(result.returncode, 0, result.stderr)



if __name__ == "__main__":
    unittest.main()
