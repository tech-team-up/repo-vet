"""Tests for repo-vet. Run: python3 -m unittest -v"""
import contextlib
import importlib.util
import io
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("repo_vet", HERE / "repo_vet.py")
rv = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rv)

# Sample leaks are built from pieces so this file doesn't trip a scan of the repo itself.
LEAK_EMAIL = "jordan" + "@no-such-company-zq7.co.uk"
GH_TOKEN = "ghp" + "_" + "a1B2" * 9


def run(*args):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
        try:
            code = rv.main([str(a) for a in args])
        except SystemExit as e:
            code = e.code if isinstance(e.code, int) else 1
    return code, buf.getvalue()


def sh(root, *cmd, stdin=None):
    return subprocess.run(cmd, cwd=root, input=stdin, capture_output=True, text=True, check=True).stdout


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.root = self.tmp / "repo"
        self.root.mkdir()
        self.write("README.md", "# Tool\n\nSee https://example.com/tool for more.\n")
        self.deny = self.tmp / "deny.txt"
        self.deny.write_text("block: Acme Widgets\nreview: Jordan\nblock re: \\bACME-\\d{3,}\\b\n")

    def write(self, name, text):
        p = self.root / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)

    def git_init(self):
        sh(self.root, "git", "init", "-q", "-b", "main")
        sh(self.root, "git", "config", "user.email", "test@example.com")
        sh(self.root, "git", "config", "user.name", "Test")

    def commit(self, msg="c"):
        sh(self.root, "git", "add", "-A")
        sh(self.root, "git", "commit", "-qm", msg)
        return sh(self.root, "git", "rev-parse", "HEAD").strip()


class ScanTests(Base):
    def test_clean_repo_passes(self):
        self.assertEqual(run(self.root)[0], 0)

    def test_secret_blocks(self):
        for text in ['KEY = "' + "sk-" + "a" * 30 + '"', "BOT = 123456789:" + "A" * 35,
                     "export DB_PASSWORD=" + "h7Gk2" * 3, "tok = " + GH_TOKEN]:
            self.write("cfg.py", text + "\n")
            code, out = run(self.root)
            self.assertEqual(code, 1, text)
            self.assertIn("secret", out)

    def test_placeholder_env_values_pass(self):
        self.write("setup.md", "export OPENAI_API_KEY=...\nexport API_KEY=$MY_KEY\nTOKEN=<your-token>\n")
        self.assertEqual(run(self.root)[0], 0)

    def test_private_shapes_block(self):
        for text in ["ssh build.tail1234" + ".ts.net", "cd /ho" + "me/jordan/projects", "mail " + LEAK_EMAIL,
                     "server at 8.8" + ".4.4", "server at 2606:4700" + ":4700::1111"]:
            self.write("notes.md", text + "\n")
            self.assertEqual(run(self.root)[0], 1, text)

    def test_code_words_that_look_like_hosts_are_only_reviews(self):
        self.write("worker.py", "import threading\nstate = threading" + ".local()\nmode = cfg" + ".lan\n")
        code, out = run(self.root)
        self.assertEqual(code, 0, out)
        self.assertIn("REVIEW", out)
        self.write("deploy.py", 'HOST = "db1' + '.internal"\nURL = "https://box' + '.internal/x"\n')
        self.assertEqual(run(self.root)[0], 1)

    def test_example_values_pass(self):
        self.write("notes.md", "mail sam@example.com, server 192.0.2.10, home /home/user/x\n")
        self.assertEqual(run(self.root)[0], 0)

    def test_denylist(self):
        self.write("notes.md", "Built for Acme Widgets, ticket ACME-1234.\n")
        code, out = run(self.root, "--denylist", self.deny)
        self.assertEqual(code, 1)
        self.assertEqual(out.count("private term"), 2)

    def test_denylist_term_split_by_invisible_character(self):
        self.write("notes.md", "Built for Acme\u200b Widgets.\n".replace("\u200b ", " ").replace("Acme", "Ac\u200bme"))
        self.assertEqual(run(self.root, "--denylist", self.deny)[0], 1)

    def test_bad_denylist_line_is_an_error(self):
        bad = self.tmp / "bad.txt"
        bad.write_text("block: zz\nAcme Corp\n")
        code, out = run(self.root, "--denylist", bad)
        self.assertEqual(code, 2)
        self.assertIn("line 2", out)

    def test_strict_needs_denylist(self):
        saved = os.environ.pop("REPO_VET_DENYLIST", None)
        try:
            self.assertEqual(run(self.root, "--strict")[0], 2)
        finally:
            if saved is not None:
                os.environ["REPO_VET_DENYLIST"] = saved

    def test_symlink_and_binary_block(self):
        (self.root / "link").symlink_to(self.root / "README.md")
        (self.root / "blob.bin").write_bytes(b"\x00\x01")
        code, out = run(self.root)
        self.assertEqual(code, 1)
        self.assertIn("symlink", out)

    def test_git_ignored_files_are_skipped(self):
        self.git_init()
        self.write(".gitignore", "secret.txt\n")
        self.write("secret.txt", LEAK_EMAIL + "\n")
        self.assertEqual(run(self.root)[0], 0)

    def test_malformed_review_file_is_a_clear_error(self):
        self.write(".repo-vet/review.json", "{not json")
        code, out = run(self.root)
        self.assertEqual(code, 2)
        self.assertIn("can't be read", out)

    def test_quoted_or_multi_part_hosts_in_code_block(self):
        for text in ['x = "build.tail1234' + '.ts.net"', 'x = "db1' + '.internal"', "x = build.box1" + ".internal"]:
            self.write("deploy.py", text + "\n")
            self.assertEqual(run(self.root)[0], 1, text)

    def test_more_secret_shapes(self):
        for text in ["https://hooks.slack" + ".com/services/T000/B000/" + "x" * 24,
                     "https://discord" + ".com/api/webhooks/123456/" + "a" * 30,
                     "SG." + "a" * 22 + "." + "b" * 40, "GOCSPX-" + "c" * 28]:
            self.write("cfg.txt", text + "\n")
            self.assertEqual(run(self.root)[0], 1, text[:30])

    def test_env_references_are_not_secrets(self):
        self.write("ci.sh", "TOKEN=${GITHUB" + "_TOKEN}\nexport API_KEY=$OTHER_VALUE_HERE\n")
        self.assertEqual(run(self.root)[0], 0)
        self.write("code.py", "_ONE_TOKEN_DECL = re.compile(r'[a-z]+:[0-9]+')\nAPI_KEY_HEADER = make_header('x-api-key')\n")
        self.assertEqual(run(self.root)[0], 0)

    def test_disguised_private_terms_are_found(self):
        for text in ["Built for Ac\u2063me Widgets.", "Built for Ac\u034fme Widgets.", "Built for Acm\u0435 Widgets."]:
            self.write("notes.md", text + "\n")
            self.assertEqual(run(self.root, "--denylist", self.deny)[0], 1, repr(text))

    def test_accepted_findings_are_stored_as_hashes(self):
        self.write("notes.md", "Ask Jordan about it.\n")
        run(self.root, "--denylist", self.deny, "--accept")
        stored = (self.root / ".repo-vet" / "review.json").read_text()
        self.assertNotIn("Jordan", stored)
        self.assertEqual(run(self.root, "--gate", "--denylist", self.deny, "--record", "Sam")[0], 0)

    def test_bad_accepted_list_is_a_clear_error(self):
        self.write(".repo-vet/review.json", '{"accepted": 5}')
        self.assertEqual(run(self.root)[0], 2)

    def test_scans_itself_clean(self):
        code, out = run(HERE)
        self.assertNotIn("BLOCK", out)


class GateTests(Base):
    def test_review_findings_need_accepting_under_gate(self):
        self.write("notes.md", "It costs $40 a month.\n")
        self.assertEqual(run(self.root)[0], 0)  # a REVIEW alone does not fail a plain scan
        self.assertEqual(run(self.root, "--gate", "--denylist", self.deny)[0], 1)
        self.assertEqual(run(self.root, "--accept")[0], 0)
        self.assertEqual(run(self.root, "--record", "Sam")[0], 0)
        self.assertEqual(run(self.root, "--gate", "--denylist", self.deny)[0], 0)

    def test_gate_fails_after_an_edit(self):
        run(self.root, "--record", "Sam")
        self.assertEqual(run(self.root, "--gate", "--denylist", self.deny)[0], 0)
        self.write("README.md", "# Tool\n\nChanged.\n")
        code, out = run(self.root, "--gate", "--denylist", self.deny)
        self.assertEqual(code, 1)
        self.assertIn("changed since the review", out)

    def test_blocks_cannot_be_accepted(self):
        self.write("x.md", LEAK_EMAIL + "\n")
        self.assertEqual(run(self.root, "--accept")[0], 1)

    def test_record_needs_a_clean_git_tree(self):
        self.git_init()
        self.commit()
        self.write("README.md", "# Tool\n\nUncommitted edit.\n")
        code, out = run(self.root, "--record", "Sam")
        self.assertEqual(code, 1)
        self.assertIn("commit or discard", out)


class PushTests(Base):
    """What gets pushed is what gets checked, not the working tree."""

    def test_rev_scans_the_commit_not_the_working_tree(self):
        self.git_init()
        self.write("cfg.py", "tok = '" + GH_TOKEN + "'\n")
        sha = self.commit()
        self.write("cfg.py", "tok = 'removed'\n")  # fixed only in the working tree
        self.assertEqual(run(self.root)[0], 0)
        self.assertEqual(run(self.root, "--rev", sha)[0], 1)

    def test_recorded_review_matches_the_pushed_commit(self):
        self.git_init()
        self.commit()
        self.assertEqual(run(self.root, "--record", "Sam")[0], 0)
        sha = self.commit("review")  # committing review.json doesn't change the reviewed content
        self.assertEqual(run(self.root, "--rev", sha, "--gate", "--denylist", self.deny)[0], 0)
        self.write("README.md", "# Tool\n\nNew text nobody reviewed.\n")
        sha2 = self.commit("unreviewed")
        self.assertEqual(run(self.root, "--rev", sha2, "--gate", "--denylist", self.deny)[0], 1)

    def test_history_finds_a_leak_removed_in_a_later_commit(self):
        self.git_init()
        self.write("cfg.py", "tok = '" + GH_TOKEN + "'\n")
        self.commit("leak")
        self.write("cfg.py", "tok = 'removed'\n")
        sha = self.commit("fix")
        self.assertEqual(run(self.root, "--rev", sha)[0], 0)
        code, out = run(self.root, "--history", sha)
        self.assertEqual(code, 1)
        self.assertIn("GitHub token", out)

    def test_history_against_a_new_remote_checks_everything(self):
        self.git_init()
        self.write("notes.md", "Built for Acme Widgets.\n")
        self.commit("old private work")
        self.write("notes.md", "Built for a client.\n")
        sha = self.commit("tidy")
        private = Path(tempfile.mkdtemp()) / "private.git"
        public = Path(tempfile.mkdtemp()) / "public.git"
        for bare in (private, public):
            sh(bare.parent, "git", "init", "-q", "--bare", str(bare))
        sh(self.root, "git", "remote", "add", "origin", str(private))
        sh(self.root, "git", "push", "-q", "origin", "main")
        sh(self.root, "git", "remote", "add", "public", str(public))
        self.assertEqual(run(self.root, "--history", sha, "--remote", "origin", "--denylist", self.deny)[0], 0)
        code, out = run(self.root, "--history", sha, "--remote", "public", "--denylist", self.deny)
        self.assertEqual(code, 1, out)
        self.assertIn("private term", out)

    def test_history_trusts_the_destination_not_local_tracking_refs(self):
        self.git_init()
        self.write("notes.md", "Built for Acme Widgets.\n")
        self.commit("old private work")
        self.write("notes.md", "Built for a client.\n")
        sha = self.commit("tidy")
        first = Path(tempfile.mkdtemp()) / "first.git"
        second = Path(tempfile.mkdtemp()) / "second.git"
        for bare in (first, second):
            sh(bare.parent, "git", "init", "-q", "--bare", str(bare))
        sh(self.root, "git", "remote", "add", "origin", str(first))
        sh(self.root, "git", "push", "-q", "origin", "main")
        sh(self.root, "git", "remote", "set-url", "origin", str(second))  # tracking refs still say 'pushed'
        code, out = run(self.root, "--history", sha, "--remote", "origin", "--denylist", self.deny)
        self.assertEqual(code, 1, out)
        code, out = run(self.root, "--history", sha, "--remote", str(second), "--denylist", self.deny)
        self.assertEqual(code, 1, out)

    def test_annotated_tag_message_is_scanned(self):
        self.git_init()
        self.write("README.md", "# Clean\n")
        self.commit("first")
        sh(self.root, "git", "tag", "-a", "v1", "-m", "Release for Acme Widgets")
        tag = sh(self.root, "git", "rev-parse", "v1").strip()
        code, out = run(self.root, "--history", tag, "--denylist", self.deny)
        self.assertEqual(code, 1, out)
        self.assertIn(":tag", out)

    def test_file_names_are_scanned(self):
        self.write("clients/acme-widgets-invoice.md", "# Invoice\n")
        deny = self.tmp / "deny2.txt"
        deny.write_text("block: acme-widgets\n")
        self.assertEqual(run(self.root, "--denylist", deny)[0], 1)

    def test_term_wrapped_across_lines_is_found(self):
        self.write("notes.md", "This was built for Acme\nWidgets last year.\n")
        self.assertEqual(run(self.root, "--denylist", self.deny)[0], 1)

    def test_more_disguises_are_folded(self):
        for text in ["Built for Ac\u180bme Widgets.", "Built for Ac\U000e0100me Widgets.", "Built for Ac\u0337me Widgets.",
                     "Built for Acme Widg\u0435ts.", "Built for Acme \u0174idgets.", "Built for A\u0441me Widgets."]:
            self.write("notes.md", text + "\n")
            self.assertEqual(run(self.root, "--denylist", self.deny)[0], 1, repr(text))

    def test_more_webhook_shapes(self):
        for text in ["https://discord" + ".com/api/v10/webhooks/123456/" + "a" * 30,
                     "https://hooks.slack" + ".com/triggers/T000/123/" + "x" * 24,
                     "https://hooks.slack" + ".com/workflows/T000/A00/123/" + "x" * 24]:
            self.write("cfg.txt", text + "\n")
            self.assertEqual(run(self.root)[0], 1, text[:40])

    def fresh_repo(self):
        self.root = Path(tempfile.mkdtemp()) / "r"
        self.root.mkdir()
        self.git_init()
        self.write("README.md", "# Clean\n")

    def test_public_ip_in_message_tag_or_name_blocks(self):
        ip = "8.8" + ".4.4"
        self.fresh_repo()
        sha = self.commit("point DNS at %s prod box" % ip)
        self.assertEqual(run(self.root, "--history", sha)[0], 1, "commit message")
        self.fresh_repo()
        self.commit("first")
        sh(self.root, "git", "tag", "-a", "v1", "-m", "released to %s" % ip)
        tag = sh(self.root, "git", "rev-parse", "v1").strip()
        self.assertEqual(run(self.root, "--history", tag)[0], 1, "tag message")
        self.fresh_repo()
        self.write("d/%s.txt" % ip, "x\n")
        sha = self.commit("add")
        self.assertEqual(run(self.root, "--history", sha)[0], 1, "file name")

    def test_nested_tags_are_all_scanned(self):
        self.git_init()
        self.write("README.md", "# Clean\n")
        self.commit("first")
        sh(self.root, "git", "tag", "-a", "inner", "-m", "for Acme Widgets")
        sh(self.root, "git", "tag", "-a", "outer", "-m", "outer clean", "inner")
        outer = sh(self.root, "git", "rev-parse", "outer").strip()
        self.assertEqual(run(self.root, "--history", outer, "--denylist", self.deny)[0], 1)

    def test_submodule_names_are_scanned(self):
        self.git_init()
        self.write("README.md", "# Clean\n")
        base = self.commit("first")
        sh(self.root, "git", "update-index", "--add", "--cacheinfo", "160000,%s,acme-widgets-client" % base)
        sh(self.root, "git", "commit", "-qm", "add submodule")
        sha = sh(self.root, "git", "rev-parse", "HEAD").strip()
        deny = self.tmp / "deny3.txt"
        deny.write_text("block: acme-widgets\n")
        self.assertEqual(run(self.root, "--history", sha, "--denylist", deny)[0], 1)
        self.assertEqual(run(self.root, "--rev", sha, "--denylist", deny)[0], 1)

    def test_terms_in_comments_and_slugs(self):
        for text in ["# built for Acme\n# Widgets", "// for Acme\n// Widgets", "> Acme\n> Widgets",
                     "acme-widgets", "ACME_WIDGETS", "AcmeWidgets", "**Acme** Widgets"]:
            self.write("notes.py", text + "\n")
            self.assertEqual(run(self.root, "--denylist", self.deny)[0], 1, text)

    def test_extra_commit_headers_are_scanned(self):
        self.git_init()
        self.write("README.md", "# Clean\n")
        self.commit("first")
        raw = sh(self.root, "git", "cat-file", "-p", "HEAD")
        head, msg = raw.split("\n\n", 1)
        new = sh(self.root, "git", "hash-object", "-t", "commit", "-w", "--stdin",
                 stdin=head + "\nx-note Acme Widgets\n\n" + msg).strip()
        self.assertEqual(run(self.root, "--history", new, "--denylist", self.deny)[0], 1)

    def test_capital_lookalikes_in_terms(self):
        for text in ["\u0391CME WIDGETS", "Acme Widg\u0415ts", "Acm\u00e9 Widgets"]:
            self.write("notes.md", text + "\n")
            self.assertEqual(run(self.root, "--denylist", self.deny)[0], 1, repr(text))

    def test_images_in_history_and_svg_text(self):
        key = "sk-" + "proj-" + "a1B2" * 8
        self.fresh_repo()
        self.write("logo.svg", "<svg><text>ssh build-server-01 " + key + "</text></svg>\n")
        self.commit("add logo")
        (self.root / "logo.svg").unlink()
        sha = self.commit("remove logo")
        deny = self.tmp / "deny4.txt"
        deny.write_text("block: build-server-01\n")
        code, out = run(self.root, "--history", sha, "--denylist", deny)
        self.assertEqual(code, 1, out)
        self.fresh_repo()
        (self.root / "pic.png").write_bytes(b"\x89PNG\r\n\x1a\n" + key.encode() + b"\x00\x01")
        sha = self.commit("png")
        self.assertEqual(run(self.root, "--rev", sha)[0], 1)
        self.fresh_repo()
        (self.root / "ok.png").write_bytes(b"\x89PNG\r\n\x1a\n\x00\x01")
        self.commit("png")
        (self.root / "ok.png").unlink()
        sha = self.commit("drop png")
        code, out = run(self.root, "--history", sha)
        self.assertEqual(code, 1, "an image no one reviewed must not leave in history")

    def test_hyphenated_terms_and_camel_case(self):
        deny = self.tmp / "deny5.txt"
        deny.write_text("block: build-server-01\nblock: Acme Widgets\n")
        for text in ["build_server_01", "Build Server 01", "build.server.01", "fetchAcmeWidgetsOrders"]:
            self.write("notes.py", text + "\n")
            self.assertEqual(run(self.root, "--denylist", deny)[0], 1, text)
        self.write("notes.py", "rebuilds server logs\n")
        self.assertEqual(run(self.root, "--denylist", deny)[0], 0)

    def test_gitmodules_is_a_text_file(self):
        self.write(".gitmodules", '[submodule "lib"]\n\tpath = lib\n\turl = https://example.com/lib.git\n')
        self.assertEqual(run(self.root)[0], 0)

    def test_history_scans_commit_messages(self):
        self.git_init()
        self.write("README.md", "# Clean\n")
        sha = self.commit("Fix for Acme Widgets, see ACME-1234")
        code, out = run(self.root, "--history", sha, "--denylist", self.deny)
        self.assertEqual(code, 1)
        self.assertIn("commit message", out)

    def test_chosen_identity_is_allowed_others_are_not(self):
        self.git_init()
        sh(self.root, "git", "config", "user.name", "Acme Widgets Bot")
        self.write("README.md", "# Clean\n")
        sha = self.commit("first")
        self.assertEqual(run(self.root, "--history", sha, "--denylist", self.deny)[0], 1)
        sh(self.root, "git", "config", "--add", "repo-vet.identity", "Acme Widgets Bot <test@example.com>")
        self.assertEqual(run(self.root, "--history", sha, "--denylist", self.deny)[0], 0)

    def test_pre_push_hook_blocks_and_allows(self):
        self.git_init()
        self.write("cfg.py", "tok = '" + GH_TOKEN + "'\n")
        self.commit("leak")
        self.write("cfg.py", "tok = 'removed'\n")
        self.commit("fix")
        sha = sh(self.root, "git", "rev-parse", "HEAD").strip()
        env = dict(os.environ, REPO_VET=str(HERE / "repo_vet.py"), REPO_VET_DENYLIST=str(self.deny))
        line = f"refs/heads/main {sha} refs/heads/main {'0' * 40}\n"
        r = subprocess.run(["sh", str(HERE / "hooks" / "pre-push")], cwd=self.root, input=line, env=env,
                           capture_output=True, text=True)
        self.assertNotEqual(r.returncode, 0, "a leak in history must stop the push")

        clean = Path(tempfile.mkdtemp()) / "clean"
        clean.mkdir()
        self.root = clean
        self.git_init()
        self.write("README.md", "# Clean\n")
        self.commit()
        run(self.root, "--record", "Sam")
        sha = self.commit("review")
        line = f"refs/heads/main {sha} refs/heads/main {'0' * 40}\n"
        r = subprocess.run(["sh", str(HERE / "hooks" / "pre-push")], cwd=self.root, input=line, env=env,
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)


if __name__ == "__main__":
    unittest.main()
