#!/usr/bin/env python3
"""repo-vet: check a repository for secrets and private details before you publish it.

Made for people turning part of a private setup (agent tools, scripts, skills) into a public repo,
where the risk is less a leaked key than a leaked hostname, customer name, home path or invoice
amount that a generic secret scanner never looks for.

Checks every file for:
  1. Secrets. Key, token, private-key, .env-style and credentialed-URL shapes.         BLOCK
  2. Privacy shapes. Email addresses, public IPs, home-folder paths, Google document
     IDs, private hostnames (.ts.net, .local, .internal ...; a REVIEW in code unless
     it is clearly a host).                                                            BLOCK
     Private IPs, UUIDs, hex IDs, ticket refs, phone numbers, money, dates, links to
     domains not on your allowlist.                                                    REVIEW
  3. Your private term list (names, domains, hosts, client names). Kept OUTSIDE the
     repo and loaded with --denylist or REPO_VET_DENYLIST. "block:" or "review:" per
     line, "block re:" / "review re:" for a regular expression.                        BLOCK / REVIEW
  4. Files: symlinks, binaries, unknown types and files over 200 KB.                   BLOCK
  5. Review gate (--gate). The content must match a recorded human review
     (.repo-vet/review.json). Any change afterwards fails the gate until someone
     reviews it again and runs --record.

BLOCK findings can never be accepted. A REVIEW finding passes once a reviewer has accepted that
exact finding in .repo-vet/review.json.

What is scanned:
  default        the working tree: git-tracked files plus untracked ones not ignored (every file
                 outside git)
  --rev REV      exactly the files in commit REV (what a push of REV publishes)
  --history REV  every file version, commit message and author/committer identity in the commits
                 a push of REV adds, and the tag itself when REV is an annotated tag. With --remote
                 NAME-or-URL, commits the destination really holds (git ls-remote) are skipped;
                 without it, the whole history of REV. BLOCK findings only.
                 Author identities you publish on purpose are listed in local git config, which is
                 never pushed:  git config --add repo-vet.identity "Name <address>"

Usage:
  repo_vet.py [PATH]                      scan the working tree, print findings
  repo_vet.py PATH --accept               accept every current REVIEW finding (after reading them!)
  repo_vet.py PATH --record "Name"        record that Name reviewed the committed content (HEAD)
  repo_vet.py PATH --rev SHA --gate       what the pre-push hook runs on the tip of each pushed ref
  repo_vet.py PATH --history SHA --remote NAME   ... and this, so older commits can't carry a leak out

Standard library only. Exit code 0 means clean, 1 means something to fix, 2 a usage error.
"""
import argparse
import hashlib
import ipaddress
import json
import os
import re
import subprocess
import sys
import unicodedata
from datetime import date
from pathlib import Path

TEXT_EXT = {".md", ".py", ".sh", ".txt", ".json", ".yaml", ".yml", ".csv", ".toml", ".js", ".mjs", ".ts", ".tsx",
            ".jsx", ".html", ".css", ".ini", ".cfg", ".conf", ".sql", ".rb", ".go", ".rs", ".java", ".php", ".rst"}
TEXT_NAMES = {"LICENSE", "Makefile", "Dockerfile", ".gitignore", ".gitattributes", "CODEOWNERS", "pre-push", "pre-commit", ".gitmodules", ".mailmap", ".editorconfig"}
PROSE_EXT = {".md", ".txt", ".rst", ""}
IMAGE_EXT = {".png", ".jpg", ".jpeg", ".webp", ".svg", ".gif", ".ico"}
SKIP_DIRS = {".git", "__pycache__", "node_modules", ".venv", "venv"}
MAX_FILE_BYTES = 200_000
STATE_DIR = ".repo-vet"
REVIEW_FILE = f"{STATE_DIR}/review.json"
ALLOW_FILE = f"{STATE_DIR}/allowed-domains.txt"

SECRET_PATTERNS = [
    ("private key", r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    ("OpenAI-style key", r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}"),
    ("GitHub token", r"\b(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{20,}"),
    ("GitLab token", r"\bglpat-[A-Za-z0-9_-]{20,}"),
    ("Hugging Face token", r"\bhf_[A-Za-z0-9]{30,}"),
    ("npm token", r"\bnpm_[A-Za-z0-9]{36}\b"),
    ("PyPI token", r"\bpypi-[A-Za-z0-9_-]{50,}"),
    ("Slack token", r"\bxox[abposr]-[A-Za-z0-9-]{10,}"),
    ("Telegram bot token", r"\b\d{8,10}:[A-Za-z0-9_-]{35}\b"),
    ("Discord bot token", r"\b[MNO][A-Za-z0-9_-]{23,27}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,40}\b"),
    ("AWS access key", r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),
    ("Google API key", r"\bAIza[0-9A-Za-z_-]{35}\b"),
    ("Google OAuth token", r"\bya29\.[0-9A-Za-z_-]{20,}"),
    ("JWT", r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
    ("Stripe key", r"\b(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{16,}"),
    ("telephony account SID", r"\b(?:AC|SK)[0-9a-f]{32}\b"),
    ("credentialed URL", r"[a-z][a-z0-9+.-]*://[^\s/:@]+:[^\s/@]+@[^\s/]+"),
    ("bearer token", r"(?i)\bbearer\s+[A-Za-z0-9._~+/-]{24,}"),
    ("assigned secret", r"(?i)\b(?:api[_-]?key|secret|token|password|passwd)\b\s*[:=]\s*['\"][^'\"\s<>{}$]{12,}['\"]"),
    ("Slack webhook", r"https://hooks\.slack\.com/(?:services|triggers|workflows)/\S+"),
    ("Discord webhook", r"https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/(?:v\d+/)?webhooks/\d+/[\w-]+"),
    ("SendGrid key", r"\bSG\.[\w-]{16,}\.[\w-]{16,}"),
    ("Google OAuth client secret", r"\bGOCSPX-[\w-]{20,}"),
    ("env-file secret", r"(?m)^\s*(?:export\s+)?[A-Z0-9_]*(?:PASSWORD|PASSWD|SECRET|TOKEN|API_?KEY|ACCESS_KEY|PRIVATE_KEY)[A-Z0-9_]*\s*=\s*(?!['\"]?(?:\$|<|\{|\.\.\.)|['\"]?(?:your|changeme|example|xxx|none|null|true|false)\b)[A-Za-z0-9_\-+/=.:@~]{12,}(?=\s|$|['\"#])"),
]
SAFE_DOMAINS = re.compile(r"(?:^|\.)(?:example\.(?:com|org|net)|example|test|invalid|localhost|users\.noreply\.github\.com)$")
DOC_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "127.0.0.0/8",
                                              "0.0.0.0/32", "2001:db8::/32", "::1/128", "::/128")]
PRIVATE_HOST_RE = re.compile(r"\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:ts\.net|local|lan|internal|intranet|corp|home\.arpa|localdomain)\b", re.I)
HOST_CONTEXT_RE = re.compile(r"(?:@|//|\bssh\s+(?:-\S+\s+)*|\bhost(?:name)?\s*[=:]\s*['\"]?)$", re.I)
HOME_PATH_RE = re.compile(r"(?:/home/|/Users/|C:\\\\?Users\\\\?)([A-Za-z0-9._-]+)")
PLACEHOLDER_USERS = {"you", "user", "username", "me", "your-user", "yourname", "name", "<user>", "example", "alice", "bob", "runner"}
PHONE_RE = re.compile(r"(?<![\w.:/-])\+?\(?\d[\d ().-]{8,16}\d(?![\w.:/-])")
SAFE_PHONE_RE = re.compile(r"07700\s?900\d{3}|555[\s.-]?01\d\d|\b0{6,}\b")
DOC_ID_RE = re.compile(r"(?<![A-Za-z0-9_-])1(?=[A-Za-z0-9_-]*[A-Z])(?=[A-Za-z0-9_-]*[a-z])(?=[A-Za-z0-9_-]*\d)(?:[A-Za-z0-9_-]{32}|[A-Za-z0-9_-]{43})(?![A-Za-z0-9_-])")
UUID_RE = re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.I)
HEX_ID_RE = re.compile(r"\b(?=[0-9a-f]*[a-f])(?=[0-9a-f]*\d)[0-9a-f]{12,40}\b")
TICKET_RE = re.compile(r"\b[A-Z]{2,5}-\d{1,5}\b")
TICKET_OK = re.compile(r"\b(?:SHA|UTF|ISO|CVE|RFC|PEP|HTTP|TLS|SSL|MP|AES|GPT|BS|EN|IEC|ES|ECMA|WCAG|AA|AAA|IPV|X)-\d")
MONEY_RE = re.compile(r"(?:[£$€]\s?\d[\d,]*(?:\.\d+)?(?:\s?[kKmM])?|\b\d[\d,]*(?:\.\d+)?\s?(?:GBP|USD|EUR|CAD|AUD)\b)")
DATE_RE = re.compile(r"\b\d{1,2}\s(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Sept|Oct|Nov|Dec)[a-z]*\s20\d\d\b|\b20\d\d-\d\d-\d\d\b")
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
IPV6_RE = re.compile(r"(?<![\w:])(?:[0-9a-f]{1,4}:){2,7}[0-9a-f]{1,4}(?![\w:])|(?<![\w:])(?:[0-9a-f]{1,4}:)+:(?:[0-9a-f]{1,4}:?)*[0-9a-f]{0,4}(?![\w:])", re.I)
URL_RE = re.compile(r"https?://([A-Za-z0-9.-]+)")
BARE_DOMAIN_RE = re.compile(r"\b((?:[a-z0-9-]+\.)+(?:com|co\.uk|uk|ca|net|org|io|app|dev|ai|xyz|info|biz|us|eu|de|fr|au|nz|shop|store|online|site|tech|cloud))\b", re.I)
CODE_FILE_RE = re.compile(r"\.(?:py|md|json|sh|js|ts|txt|yaml|yml|toml)$")
_EXTRA_INVISIBLE = (set("\u115f\u1160\u180b\u180c\u180d\u180e\u180f\u2800\u3164")
                    | {chr(c) for c in range(0xFE00, 0xFE10)} | {chr(c) for c in range(0xE0100, 0xE01F0)})
_LOOKALIKE_NAME = re.compile(r"(?:LATIN|GREEK|CYRILLIC|ARMENIAN)(?: SMALL| CAPITAL)? LETTER"
                             r"(?: SMALL CAPITAL| SCRIPT| DOTLESS| CLOSED| OPEN| TURNED| REVERSED| BARRED| LONG| INSULAR)? ([A-Z])(?: WITH .+)?")


def _build_confusables():
    """Letters from other alphabets that look like Latin ones, mapped to the Latin letter."""
    m = dict(zip("\u0430\u0435\u043e\u0440\u0441\u0443\u0445\u0456\u0458\u0455\u0501\u051b\u051d\u04bb"
                 "\u043a\u043c\u0442\u043d\u0432\u0433"
                 "\u03bf\u03b1\u03b5\u03b9\u03ba\u03bd\u03c1\u03c4\u03c5\u03c7\u03b2\u03b7\u03bc\u03b6"
                 "\u0585\u0578\u057d\u0566\u0251",
                 "aeopcyxijsdqwhkmthbroaeikvptuxbnuzouuza"))
    for cp in [*range(0x00C0, 0x0590), *range(0x1D00, 0x1DC0), *range(0x1E00, 0x2000), *range(0x2C60, 0x2C80),
               *range(0xA720, 0xA800), *range(0xAB30, 0xAB70)]:
        found = _LOOKALIKE_NAME.fullmatch(unicodedata.name(chr(cp), ""))
        if found:
            m.setdefault(chr(cp), found.group(1).lower())
    return str.maketrans(m)


_CONFUSABLES = _build_confusables()
# Capitals are mapped before case-folding, because Greek capital N folds to a small nu that looks like v.
_CAPITALS = str.maketrans(dict(zip(
    "\u0391\u0392\u0395\u0396\u0397\u0399\u039a\u039c\u039d\u039f\u03a1\u03a4\u03a5\u03a7"
    "\u0410\u0412\u0415\u041a\u041c\u041d\u041e\u0420\u0421\u0422\u0425\u0406\u0408\u0405",
    "ABEZHIKMNOPTYXABEKMHOPCTXIJS")))
ATTRIBUTE_SUFFIXES = {"local", "lan", "internal", "corp", "intranet"}


class Finding:
    def __init__(self, level, path, line, kind, text):
        self.level, self.path, self.line, self.kind, self.text = level, path, line, kind, text

    def key(self):
        return f"{self.path}:{self.kind}:{self.text}"

    def akey(self):
        """How an accepted finding is recorded: a hash, so review.json doesn't repeat the text."""
        return "sha256:" + hashlib.sha256(self.key().encode()).hexdigest()[:32]

    def __str__(self):
        return f"{self.level:6} {self.path}:{self.line}  {self.kind}  {self.text!r}"


def domain_allowed(domain, allowed):
    domain = domain.lower().rstrip(".")
    if SAFE_DOMAINS.search(domain):
        return True
    parts = domain.split(".")
    return any(".".join(parts[i:]) in allowed for i in range(len(parts)))


def load_allowed(text):
    allowed = set()
    for raw in (text or "").splitlines():
        d = raw.split("#", 1)[0].strip().lower()
        if d:
            allowed.add(d)
    return allowed


def fold(text):
    """Fold look-alike characters and drop invisible ones, so a term can't be split to slip past."""
    text = unicodedata.normalize("NFKD", text)
    text = "".join(c for c in text if unicodedata.category(c) not in ("Cf", "Mn", "Me") and c not in _EXTRA_INVISIBLE)
    return unicodedata.normalize("NFKC", text.translate(_CAPITALS).translate(_CONFUSABLES))


def load_denylist(path, strict):
    path = path or os.environ.get("REPO_VET_DENYLIST")
    if not path:
        if strict:
            print("repo-vet: no private term list. Pass --denylist or set REPO_VET_DENYLIST.", file=sys.stderr)
            sys.exit(2)
        return []
    terms = []  # (level, regex, lowercase needle or None)
    for n, raw in enumerate(Path(path).expanduser().read_text(encoding="utf-8").splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        m = re.match(r"^(block|review)( re)?:\s*(.+)$", line)
        if not m:
            print(f"repo-vet: line {n} of the private term list doesn't start with block:, review:, "
                  f"block re: or review re:, so it would be ignored. Fix it.", file=sys.stderr)
            sys.exit(2)
        level, is_re, term = m.group(1).upper(), bool(m.group(2)), fold(m.group(3))
        if is_re:
            terms.append((level, re.compile(term, re.I), None))
            continue
        edge_before = r"(?:(?<![A-Za-z0-9])|(?-i:(?<=[a-z])(?=[A-Z])))"   # word start or fetch|AcmeWidgets
        edge_after = r"(?:(?![A-Za-z0-9])|(?-i:(?<=[a-z])(?=[A-Z])))"     # word end or AcmeWidgets|Orders
        pre = edge_before if term[:1].isalnum() else ""
        post = edge_after if term[-1:].isalnum() else ""
        flags = 0 if (len(term) <= 4 and term[:1].isupper()) else re.I  # short names that are also words
        join = r"(?:[\s_.*-]|(?<=\n)[ \t]*(?:#+|//+|/?\*+|>+|--|;+))*"
        pieces = [p for p in re.split(r"[\s_.\-]+", term) if p] or [term]
        body = join.join(re.escape(part) for part in pieces)
        terms.append((level, re.compile(pre + body + post, flags), pieces[0].lower()))
    if strict and not terms:
        print("repo-vet: the private term list is empty.", file=sys.stderr)
        sys.exit(2)
    return terms


def scan_text(rel, text, findings, allowed, denylist, light=False):
    """light=True: only secrets, the private list and hard privacy shapes (for the allowlist file)."""
    text = fold(text)
    lowered = text.lower()
    denylist = [t for t in denylist if t[2] is None or t[2] in lowered]
    prose = Path(rel).suffix.lower() in PROSE_EXT
    for level, rx, _needle in denylist:  # over the whole text, so a term wrapped across lines is found
        for m in rx.finditer(text):
            findings.append(Finding(level, rel, text.count("\n", 0, m.start()) + 1,
                                    "private term" if level == "BLOCK" else "watch term", re.sub(r"\s+", " ", m.group(0))[:120]))
    for kind, pat in SECRET_PATTERNS[-1:]:  # multi-line shape, reported by line
        for m in re.finditer(pat, text):
            findings.append(Finding("BLOCK", rel, text.count("\n", 0, m.start()) + 1, "secret: " + kind, m.group(0).strip()[:120]))
    for i, line in enumerate(text.splitlines(), 1):
        def add(level, kind, t):
            findings.append(Finding(level, rel, i, kind, t.strip()[:120]))
        for kind, pat in SECRET_PATTERNS[:-1]:
            for m in re.finditer(pat, line):
                add("BLOCK", "secret: " + kind, m.group(0))
        for m in EMAIL_RE.finditer(line):
            if not domain_allowed(m.group(0).split("@", 1)[1], set()):
                add("BLOCK", "email address", m.group(0))
        for m in PRIVATE_HOST_RE.finditer(line):
            host, before = m.group(0), line[:m.start()]
            # Only a two-part name in code, outside quotes and away from @, // or ssh, can be an
            # attribute (Python's thread-local storage, say). Every other match is a host.
            attribute_like = (not prose and host.count(".") == 1
                              and host.rsplit(".", 1)[1].lower() in ATTRIBUTE_SUFFIXES
                              and not HOST_CONTEXT_RE.search(before)
                              and before.count('"') % 2 == 0 and before.count("'") % 2 == 0)
            add("REVIEW" if attribute_like else "BLOCK", "private hostname", host)
        for m in HOME_PATH_RE.finditer(line):
            if m.group(1).lower() not in PLACEHOLDER_USERS:
                add("BLOCK", "home folder path", m.group(0))
        for m in DOC_ID_RE.finditer(line):
            add("BLOCK", "document ID", m.group(0))
        for rx in (IPV4_RE, IPV6_RE):
            for m in rx.finditer(line):
                try:
                    ip = ipaddress.ip_address(m.group(0))
                except ValueError:
                    continue
                if not any(ip in n for n in DOC_NETS if n.version == ip.version):
                    add("REVIEW" if (ip.is_private or ip.is_link_local) else "BLOCK", "IP address", m.group(0))
        if light:
            continue
        for m in UUID_RE.finditer(line):
            if len(set(m.group(0).replace("-", ""))) > 3:
                add("REVIEW", "UUID", m.group(0))
        for m in HEX_ID_RE.finditer(line):
            if len(set(m.group(0))) > 4:
                add("REVIEW", "hex ID", m.group(0))
        for m in TICKET_RE.finditer(line):
            if not TICKET_OK.match(m.group(0)):
                add("REVIEW", "ticket reference", m.group(0))
        for m in PHONE_RE.finditer(line):
            digits = re.sub(r"\D", "", m.group(0))
            if len(digits) >= 10 and not SAFE_PHONE_RE.search(m.group(0)) and not re.fullmatch(r"(?:19|20)\d\d\d{6,}", digits):
                add("REVIEW", "phone number", m.group(0))
        for m in MONEY_RE.finditer(line):
            add("REVIEW", "money amount", m.group(0))
        for m in DATE_RE.finditer(line):
            add("REVIEW", "dated reference", m.group(0))
        seen = set()
        for m in URL_RE.finditer(line):
            host = m.group(1).lower()
            seen.add(host)
            if not domain_allowed(host, allowed):
                add("REVIEW", "link to unlisted domain", host)
        for m in BARE_DOMAIN_RE.finditer(line):
            host = m.group(1).lower()
            if any(host == s or host.endswith("." + s) or s.endswith("." + host) for s in seen) or CODE_FILE_RE.search(host):
                continue
            if not domain_allowed(host, allowed):
                add("REVIEW", "unlisted domain", host)


# ---- file sources ------------------------------------------------------------------------------

def git(root, *args, binary=False):
    r = subprocess.run(["git", "-C", str(root), *args], capture_output=True, timeout=120)
    if r.returncode != 0:
        raise RuntimeError(r.stderr.decode(errors="replace").strip() or "git failed")
    return r.stdout if binary else r.stdout.decode()


def is_git(root):
    try:
        return git(root, "rev-parse", "--show-toplevel").strip() != ""
    except (RuntimeError, FileNotFoundError, subprocess.TimeoutExpired):
        return False


def worktree_items(root):
    """-> [(rel, bytes or None, kind)] kind is 'file' or 'symlink'."""
    if is_git(root):
        names = git(root, "ls-files", "-z", "--cached", "--others", "--exclude-standard").split("\0")
        paths = sorted({root / n for n in names if n})
    else:
        paths = sorted(p for p in root.rglob("*") if not any(part in SKIP_DIRS for part in p.relative_to(root).parts))
    out = []
    for p in paths:
        rel = p.relative_to(root).as_posix()
        if p.is_dir() and not p.is_symlink():
            out.append((rel, None, "gitlink"))
        elif p.is_symlink():
            out.append((rel, None, "symlink"))
        elif p.is_file():
            out.append((rel, p.read_bytes(), "file"))
    return out


def tree_entries(root, rev):
    """-> [(rel, blob sha, kind)] for every file in commit rev."""
    out = []
    for entry in git(root, "ls-tree", "-r", "-z", "--full-tree", rev).split("\0"):
        if not entry:
            continue
        meta, rel = entry.split("\t", 1)
        mode, typ, sha = meta.split()
        if typ == "blob":
            out.append((rel, sha, "symlink" if mode == "120000" else "file"))
        elif typ == "commit":
            out.append((rel, sha, "gitlink"))
    return out


def read_blobs(root, shas):
    shas = sorted(set(shas))
    if not shas:
        return {}
    r = subprocess.run(["git", "-C", str(root), "cat-file", "--batch"], input=("\n".join(shas) + "\n").encode(),
                       capture_output=True, timeout=300, check=True)
    data, pos, out = r.stdout, 0, {}
    for sha in shas:
        header_end = data.index(b"\n", pos)
        _sha, _typ, size = data[pos:header_end].split()
        start = header_end + 1
        out[sha] = data[start:start + int(size)]
        pos = start + int(size) + 1
    return out


def rev_items(root, rev):
    entries = tree_entries(root, rev)
    blobs = read_blobs(root, [sha for _, sha, kind in entries if kind == "file"])
    return [(rel, blobs.get(sha) if kind == "file" else None, kind) for rel, sha, kind in entries]


def content_hash(items):
    h = hashlib.sha256()
    for rel, data, kind in sorted(items, key=lambda x: x[0]):
        if rel == REVIEW_FILE or kind != "file":
            continue
        h.update(rel.encode() + b"\0" + data + b"\0")
    return "sha256:" + h.hexdigest()


def is_text_name(rel):
    name, ext = Path(rel).name, Path(rel).suffix.lower()
    return ext in TEXT_EXT or name in TEXT_NAMES or name.endswith(".env.example")


def scan_items(items, allowed, denylist):
    findings = []
    for rel, data, kind in items:
        scan_text(rel + " (file name)", rel, findings, allowed, denylist, light=True)
        if kind == "gitlink":
            continue  # a submodule: only its name is published here
        if rel == REVIEW_FILE and kind == "file":
            try:
                scan_text(rel, data.decode("utf-8"), findings, allowed, denylist, light=True)
            except UnicodeDecodeError:
                findings.append(Finding("BLOCK", rel, 0, "file", "not UTF-8 text"))
            continue
        if kind == "symlink":
            findings.append(Finding("BLOCK", rel, 0, "file", "symlink"))
            continue
        if len(data) > MAX_FILE_BYTES:
            findings.append(Finding("BLOCK", rel, 0, "file", f"over {MAX_FILE_BYTES // 1000} KB"))
            continue
        if Path(rel).suffix.lower() in IMAGE_EXT:
            findings.append(Finding("REVIEW", rel, 0, "image", "check it shows nothing private and has no metadata"))
            if Path(rel).suffix.lower() == ".svg":
                try:
                    scan_text(rel, data.decode("utf-8"), findings, allowed, denylist)
                    continue
                except UnicodeDecodeError:
                    pass
            # Raster images (and SVGs that aren't UTF-8): text hiding in the bytes or metadata
            raw = data.decode("latin-1")
            for kind_name, pat in SECRET_PATTERNS[:-1]:
                for m in re.finditer(pat, raw):
                    findings.append(Finding("BLOCK", rel, 0, "secret in image bytes: " + kind_name, m.group(0)[:120]))
            folded = fold(raw)
            for level, rx, _needle in denylist:
                for m in rx.finditer(folded):
                    findings.append(Finding(level, rel, 0, "private term in image bytes", m.group(0)[:120]))
            continue
        if not is_text_name(rel):
            findings.append(Finding("BLOCK", rel, 0, "file", f"{Path(rel).suffix or Path(rel).name}: not a known text file type"))
            continue
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            findings.append(Finding("BLOCK", rel, 0, "file", "not UTF-8 text"))
            continue
        # The allowlist names domains on purpose, so only the hard checks apply to it.
        scan_text(rel, text, findings, allowed, denylist, light=(rel == ALLOW_FILE))
    return findings


def has_object(root, sha):
    try:
        git(root, "cat-file", "-e", sha + "^{commit}")
        return True
    except RuntimeError:
        return False


def commit_headers(root, c):
    """Header lines of a commit other than tree, parent, author, committer and the signature:
    encoding, mergetag (a merged tag's message) and any extra header."""
    raw = git(root, "cat-file", "-p", c)
    head = raw.split("\n\n", 1)[0]
    out, skipping = [], False
    for line in head.splitlines():
        if line.startswith(" "):
            if not skipping:
                out.append(line)
            continue
        key = line.split(" ", 1)[0]
        skipping = key in ("tree", "parent", "author", "committer", "gpgsig", "gpgsig-sha256")
        if not skipping:
            out.append(line)
    return "\n".join(out)


def history_findings(root, rev, allowed, denylist, remote=None, remote_sha=None):
    """BLOCK findings in every file version, commit message and author/committer identity in the
    commits a push of rev to remote would add. Without a remote: every commit reachable from rev."""
    args = [rev]
    held = {remote_sha} if remote_sha and set(remote_sha) != {"0"} else set()
    if remote:
        # Ask the destination what it holds. Local remote-tracking refs can't be trusted: the remote's
        # URL may have changed, or its push URL may differ. If it can't be asked, scan everything.
        try:
            held |= {line.split()[0] for line in git(root, "ls-remote", remote).splitlines() if line.strip()}
        except (RuntimeError, subprocess.TimeoutExpired):
            pass
    args += ["^" + sha for sha in sorted(held) if has_object(root, sha)]
    commits = git(root, "rev-list", *args).split()
    seen, todo = set(), []
    for c in commits:
        for rel, sha, kind in tree_entries(root, c):
            if (rel, sha) not in seen:
                seen.add((rel, sha))
                todo.append((c, rel, sha, kind))
    blobs = read_blobs(root, [sha for _, _, sha, kind in todo if kind == "file"])
    findings = []
    try:
        tip = {(rel, sha) for rel, sha, _ in tree_entries(root, rev)}
    except RuntimeError:
        tip = set()
    for c, rel, sha, kind in todo:
        items = [(rel, blobs.get(sha) if kind == "file" else None, kind)]
        for f in scan_items(items, allowed, denylist):
            if f.kind == "image" and (rel, sha) not in tip:
                f.level, f.text = "BLOCK", "an image version that isn't in the reviewed tip, so no one has looked at it"
            if f.level == "BLOCK":
                f.path = f"{c[:10]}:{f.path}"
                findings.append(f)
    try:
        chosen = {i.strip() for i in git(root, "config", "--get-all", "repo-vet.identity").splitlines() if i.strip()}
    except RuntimeError:
        chosen = set()
    obj, seen_tags = rev, set()
    while git(root, "cat-file", "-t", obj).strip() == "tag" and obj not in seen_tags:  # nested tags too
        seen_tags.add(obj)
        found = []
        body = git(root, "cat-file", "-p", obj)
        tagger = re.search(r"(?m)^tagger (.*<[^>]*>)", body)
        if tagger and tagger.group(1).strip() in chosen:
            body = body.replace(tagger.group(0), "tagger (chosen identity)")
        scan_text(f"{obj[:10]}:tag", body, found, allowed, denylist, light=True)
        findings += [f for f in found if f.level == "BLOCK"]
        target = re.search(r"(?m)^object ([0-9a-f]+)", body)
        if not target:
            break
        obj = target.group(1)
    for c in commits:
        author, committer, message = git(root, "show", "-s", "--format=%an <%ae>%x00%cn <%ce>%x00%B", c).split("\0", 2)
        found = []
        scan_text(f"{c[:10]}:commit message", message, found, allowed, denylist, light=True)
        scan_text(f"{c[:10]}:commit headers", commit_headers(root, c), found, allowed, denylist, light=True)
        for who in {author.strip(), committer.strip()} - chosen:
            scan_text(f"{c[:10]}:commit identity", who, found, allowed, denylist, light=True)
        findings += [f for f in found if f.level == "BLOCK"]
    return commits, findings


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("path", nargs="?", default=".")
    ap.add_argument("--denylist", help="private term list (or set REPO_VET_DENYLIST); keep it outside the repo")
    ap.add_argument("--strict", action="store_true", help="fail unless the private term list is loaded")
    ap.add_argument("--gate", action="store_true", help="also require a recorded review of exactly this content")
    ap.add_argument("--rev", help="scan the files of this commit instead of the working tree")
    ap.add_argument("--history", metavar="REV", help="scan every commit a push of REV adds (BLOCKs only)")
    ap.add_argument("--remote", help="with --history: the remote name or URL being pushed to; commits it really holds (asked with git ls-remote) are skipped")
    ap.add_argument("--remote-sha", help="with --history: the remote's current commit for the pushed ref")
    ap.add_argument("--accept", action="store_true", help="accept every current REVIEW finding")
    ap.add_argument("--record", metavar="REVIEWER", help="record a review of the committed content")
    a = ap.parse_args(argv)

    root = Path(a.path).resolve()
    denylist = load_denylist(a.denylist, a.strict or a.gate)
    in_git = is_git(root)
    if (a.rev or a.history) and not in_git:
        print("repo-vet: --rev and --history need a git repository", file=sys.stderr)
        return 2
    review_path = root / REVIEW_FILE
    try:
        review = json.loads(review_path.read_text(encoding="utf-8")) if review_path.exists() else {}
        if not isinstance(review, dict):
            raise ValueError("not a JSON object")
    except ValueError as e:
        print(f"repo-vet: {REVIEW_FILE} can't be read ({e}). Fix or delete it.", file=sys.stderr)
        return 2
    accepted = review.get("accepted", [])
    if not isinstance(accepted, list) or not all(isinstance(x, str) for x in accepted):
        print(f"repo-vet: 'accepted' in {REVIEW_FILE} must be a list of strings. Fix or delete it.", file=sys.stderr)
        return 2
    accepted = set(accepted)

    if a.history:
        allowed = load_allowed(next((d.decode() for r, d, k in rev_items(root, a.history) if r == ALLOW_FILE and k == "file"), ""))
        commits, findings = history_findings(root, a.history, allowed, denylist, a.remote, a.remote_sha)
        for f in findings:
            print(f)
        print(f"\nrepo-vet history: {len(commits)} commits, {len(findings)} block findings: {'FAIL' if findings else 'PASS'}")
        return 1 if findings else 0

    if a.record and in_git:
        dirty = [l for l in git(root, "status", "--porcelain").splitlines() if not l[3:].startswith(STATE_DIR + "/")]
        if dirty:
            print("repo-vet: commit or discard these changes first, so the review covers exactly what will be pushed:")
            print("\n".join("  " + l for l in dirty))
            return 1
    source = a.rev or ("HEAD" if (a.record and in_git) else None)
    items = rev_items(root, source) if source else worktree_items(root)
    allowed = load_allowed(next((d.decode() for r, d, k in items if r == ALLOW_FILE and k == "file"), ""))
    findings = scan_items(items, allowed, denylist)

    if a.accept or a.record:
        blocks = [f for f in findings if f.level == "BLOCK"]
        if blocks:
            for f in blocks:
                print(f)
            print("repo-vet: fix every BLOCK finding first; they can never be accepted.")
            return 1
        if a.accept:
            accepted |= {f.akey() for f in findings if f.level == "REVIEW"}
            review["accepted"] = sorted(accepted)
        if a.record:
            open_reviews = [f for f in findings if f.level == "REVIEW" and f.akey() not in accepted]
            if open_reviews:
                for f in open_reviews:
                    print(f)
                print("repo-vet: accept or fix the REVIEW findings above before recording a review.")
                return 1
            review.update(reviewed_by=a.record, reviewed_on=date.today().isoformat(), hash=content_hash(items))
        review_path.parent.mkdir(exist_ok=True)
        review_path.write_text(json.dumps(review, indent=1) + "\n", encoding="utf-8")
        what = f"recorded the review by {a.record}" if a.record else "accepted the REVIEW findings"
        print(f"repo-vet: {what} in {REVIEW_FILE}. Commit that file.")
        return 0

    failed = False
    for f in findings:
        if f.level == "REVIEW" and f.akey() in accepted:
            continue
        print(f)
        if f.level == "BLOCK" or a.gate:
            failed = True
    if a.gate:
        if not review.get("hash"):
            print(f'GATE   no recorded review. Read everything, then run: repo_vet.py {a.path} --record "Your name"')
            failed = True
        elif review["hash"] != content_hash(items):
            print(f"GATE   changed since the review of {review.get('reviewed_on')} by {review.get('reviewed_by')}. "
                  f"Review the changes, then --record again")
            failed = True
    blocks = sum(f.level == "BLOCK" for f in findings)
    reviews = sum(f.level == "REVIEW" and f.akey() not in accepted for f in findings)
    print(f"\nrepo-vet: {source or 'working tree'}, {len(items)} files, {blocks} block, {reviews} open review findings, "
          f"private list {'loaded (%d terms)' % len(denylist) if denylist else 'NOT loaded'}, "
          f"gate {'on' if a.gate else 'off'}: {'FAIL' if failed else 'PASS'}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
