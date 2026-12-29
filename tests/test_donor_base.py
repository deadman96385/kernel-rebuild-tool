from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import unittest

from krlib import donor_base


class DonorBaseTests(unittest.TestCase):
    def test_finds_the_release_the_source_started_from(self):
        with TemporaryDirectory() as tmp:
            repo, final = Path(tmp)/"donor", Path(tmp)/"final"
            repo.mkdir(), final.mkdir()

            def git(*args):
                return subprocess.run(["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@example.com", *args],
                                      check=True, capture_output=True).stdout.decode().strip()
            git("init", "-q")
            ids = []
            for text in ("int a;\n", "int a;\nint b;\n", "int a;\nint b;\nint check;\n"):
                (repo/"x.c").write_text(text)
                git("add", "."), git("commit", "-q", "-m", "step")
                ids.append(git("rev-parse", "HEAD"))
            # Comments, spacing and line markers do not count. A new file does not count either.
            (final/"x.c").write_text("/* vendor */\nint  a;\n#line 7\nint b;\n\n")
            (final/"new.c").write_text("int added;\n")
            before = git("status", "--porcelain"), git("for-each-ref")
            result = donor_base.rank(repo, final)
            self.assertEqual((0, 0, ids[1]), result[0][:3])
            self.assertEqual({ids[0], ids[2]}, {r[2] for r in result[1:]})
            self.assertEqual([("x.c", 1)], result[1][3])
            self.assertEqual(before, (git("status", "--porcelain"), git("for-each-ref")))
            self.assertEqual(3, len(donor_base.rank(repo, final, skip=r"^x\.c$")))
            self.assertTrue(all(r[0] == 0 for r in donor_base.rank(repo, final, skip=r"^x\.c$")))


if __name__ == "__main__":
    unittest.main()
