# repo-vet

Check a repository for secrets and private details before you make it public.

Secret scanners look for keys. When you turn part of a private setup into a public repo (agent tools, scripts, skills, config), the more common leak is everything else: a server's hostname, a home-folder path with your username in it, a customer's name, an invoice amount, a ticket number from your tracker, a Google Doc ID. repo-vet looks for those too, checks your own list of private terms, and its push hook won't let a commit out until a person has reviewed exactly the content that commit publishes.

It is one Python file using only the standard library.

## What it checks

- Secrets: private keys, OpenAI, Anthropic, GitHub, GitLab, Hugging Face, npm, PyPI, Slack, Telegram, Discord, AWS, Google, Stripe and telephony key shapes, SendGrid keys, Google OAuth client secrets, Slack and Discord webhook URLs (including Slack triggers and workflows and versioned Discord URLs), JWTs, bearer tokens, passwords in URLs, quoted secret assignments and `.env`-style `SOMETHING_TOKEN=value` lines. Always a BLOCK.
- Hard privacy shapes: email addresses (except example domains), public IPv4 and IPv6 addresses, home-folder paths with a real username, Google document IDs, and private hostnames (`.ts.net`, `.local`, `.internal`, `.lan` and so on). Always a BLOCK, except a two-part name in code that could be an attribute (Python's thread-local storage, say), outside quotes and not after `@`, `//` or `ssh`, ending `.local`, `.lan`, `.internal`, `.corp` or `.intranet`. That is a REVIEW, so the gate still makes someone look at it.
- Softer shapes, a REVIEW each: private IPs, UUIDs, long hex IDs, ticket references like `ABC-123`, phone numbers, money amounts, dates, and links to domains not on your allowlist.
- Your private term list: names, domains, hosts, clients, product codes. Kept outside the repo. Text is decomposed first, accents, marks and invisible characters are removed, and letters from other alphabets that look like Latin ones are mapped to Latin, so a name can't easily be split or disguised to slip past. A multi-word term is found even when it wraps onto the next line (also inside comments or quotes) or is written as a slug (`acme-corp`, `ACME_CORP`, `AcmeCorp`, `fetchAcmeCorpOrders`). A term listed with hyphens, dots or underscores matches the other forms too. Run-together lowercase (`acmecorpapi`) needs its own `block re:` line. File, folder and submodule names are checked too. Lowercase or unhyphenated internal references (`ref1234`) aren't caught by the ticket shape; add a `block re:` line for your own formats.
- Files: symlinks, binaries, unknown file types and anything over 200 KB are blocked. Images are a REVIEW, since they can show anything. SVG text is scanned like any other text, every image's bytes are checked for secrets and listed terms, and in a push's history an image version that isn't in the reviewed tip is a BLOCK, because no one has looked at it.

A BLOCK can never be accepted: fix it. A REVIEW passes once you've looked at it and accepted that exact finding.

## Quick start

```bash
git clone https://github.com/tech-team-up/repo-vet ~/repo-vet
python3 ~/repo-vet/repo_vet.py path/to/your-repo
```

Make a private term list outside the repo (see `denylist.example.txt` for the format) and use it on every run:

```bash
export REPO_VET_DENYLIST=~/.config/repo-vet/denylist.txt
python3 ~/repo-vet/repo_vet.py path/to/your-repo --strict
```

A good list is long. Pull it from your real setup rather than from memory: every domain you own, every server name, your team's and clients' names, email addresses, account and project names, and a regular expression for any ID format you use internally. Put ordinary words and services you link to publicly on `review:` lines so they're looked at without blocking. A line that doesn't start with `block:`, `review:`, `block re:` or `review re:` is an error, so nothing in the list is silently ignored.

## The review gate

Commit your work first. The review covers the committed content, because that's what gets pushed.

```bash
python3 ~/repo-vet/repo_vet.py my-repo                  # read every finding
python3 ~/repo-vet/repo_vet.py my-repo --accept         # accept the REVIEW findings you've checked
python3 ~/repo-vet/repo_vet.py my-repo --record "Sam"   # record that Sam reviewed HEAD
git -C my-repo add .repo-vet && git -C my-repo commit -m "Record review"
```

The review is stored in `.repo-vet/review.json` with a hash of every file. Accepted findings are stored as hashes too, so the file doesn't repeat what was found, and it is scanned like everything else. Committing that file doesn't change the hash. Any other change fails the gate until someone reviews it again.

## Checking every push

Install the hook in the repo you're publishing:

```bash
mkdir -p my-repo/hooks
cp ~/repo-vet/hooks/pre-push my-repo/hooks/
git -C my-repo config core.hooksPath hooks
export REPO_VET=~/repo-vet/repo_vet.py
```

For each ref being pushed, the hook runs two checks:

- `--rev <commit> --gate --strict` scans exactly the files in the tip commit of that ref, not your working folder, and requires the recorded review to match them.
- `--history <commit> --remote <url> --strict` scans every file version, commit message and author identity (and an annotated tag's message and tagger) in the commits the destination doesn't hold yet. It asks the destination with `git ls-remote` rather than trusting your local copy of its branches, so a secret committed and then deleted can't leave in the history. Pushing an existing private history to a new public remote checks all of it. It reports BLOCK findings only.

If your private term list includes your own name, tell repo-vet which author identities you publish on purpose. The list lives in the repo's local git config, so it is never pushed:

```bash
git -C my-repo config --add repo-vet.identity "Sam Example <sam@example.com>"
```

Commit messages are always scanned, whoever wrote them.

`core.hooksPath` replaces `.git/hooks`, so move any hooks you already use into `hooks/` as well.

Domains you link to often (your project site, documentation sites) go in `.repo-vet/allowed-domains.txt`, one per line.

## What it won't catch

It matches shapes and terms. It can't tell that a story in your README describes a real incident, that an example is obviously your own business, or that a comment says how your servers are laid out. Before a repo goes public, have someone who didn't write it read it cold, looking for exactly that.

The history check covers the commits the destination doesn't hold, as `git ls-remote` reports it; if the destination can't be reached it checks everything. To check a whole history by hand, run `--history HEAD` without `--remote`. Publishing from a fresh single-commit repository is still the simplest way to be sure old commits don't come along.

## Tests

```bash
python3 -m unittest -v
```

## Licence

MIT. See `LICENSE`.
