# Full Repo Scanner

Scans a **whole repository** (not just a PR diff) and writes one report covering:

| Area | Tool |
|---|---|
| 🔑 Leaked secrets (optionally across git history) | [gitleaks](https://github.com/gitleaks/gitleaks) |
| 📦 Vulnerable dependencies (npm, PyPI, Go, Maven/Gradle, Cargo, …) | [OSV-Scanner](https://github.com/google/osv-scanner) |
| 🛡️ Security issues in every major language + GitHub Actions | [Semgrep](https://semgrep.dev) (`p/default`) |
| 🛡️ Python security | [Bandit](https://github.com/PyCQA/bandit) |
| 🐞 Python bugs and ✂️ code that can be simplified | [Ruff](https://docs.astral.sh/ruff/) (`F,B,SIM,C4,PERF,RET,PIE,UP,C901,…`) |
| 🐞 JS/TS bugs, security & ✂️ simplification | [ESLint](https://eslint.org) (zero-config flat config + TypeScript parser) |
| 🤖 AI audit: vulnerabilities, bugs, simplification, better patterns | [PR-Agent fork](https://github.com/JWEB0689/pr-agent) + Gemini |

The AI pass feeds the codebase to PR-Agent in batches (each batch is presented as a "PR" that adds those files to an
empty branch, using PR-Agent's local git provider), with instructions to audit it as existing production code.

## Option 1: scan any repo from this repo's Actions tab

1. Add a `GEMINI_API_KEY` secret to **this** repo (Settings → Secrets and variables → Actions).
2. Actions → **Full repo scan** → **Run workflow** → paste `https://github.com/owner/repo` or `owner/repo`.
3. Read the report in the job summary, the `full-repo-scan` artifact, or the issue it opens here.

Private target repos: add a `SCAN_TOKEN` secret (a PAT with read access) to this repo.

## Option 2: let a repo scan itself (uses that repo's existing `GEMINI_API_KEY`)

Copy [`examples/caller-workflow.yml`](examples/caller-workflow.yml) to `.github/workflows/full-repo-scan.yml` in the
target repo. It runs on demand and every Monday, and keeps one **Full repo scan** issue up to date.

## Option 3: run locally

```bash
bash install-tools.sh                      # semgrep, bandit, ruff, eslint, gitleaks, osv-scanner, pr-agent
export PATH="$HOME/.local/bin:$PATH"
export GEMINI_API_KEY=...                  # optional; omit or pass --no-ai for static tools only
python3 scan.py https://github.com/owner/repo
python3 scan.py ./some/local/checkout --no-ai
```

Output goes to `scan-report/`: `REPORT.md`, `findings.json` (all static findings, normalised), `ai/batch-NN.md`, and
raw tool JSON in `raw/`.

### Useful flags

| Flag | Default | Meaning |
|---|---|---|
| `--ref` | default branch | branch/tag to scan |
| `--history` | off | full clone + scan every commit for secrets |
| `--no-ai` | off | static tools only |
| `--model` | `gemini/gemini-3.8-flash` | any LiteLLM model PR-Agent supports, e.g. `gemini/gemini-3.5-pro` |
| `--ai-batch-bytes` | 200000 | source bytes per AI batch |
| `--max-ai-batches` | 10 | cost cap; the report says when files were left out |
| `--semgrep-config` | `p/default` | comma-separated Semgrep rulesets |
| `--fail-on` | `never` | exit 1 if any finding is at/above `critical`/`high`/`medium`/`low` (CI gate) |

Missing tools are skipped and marked in the report, so the scanner still works with only some of them installed.
