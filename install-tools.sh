#!/usr/bin/env bash
# Install every tool scan.py can use into ~/.local/bin (Linux x86_64 / macOS arm64+x86_64).
# Requires: git, python3, curl, and uv (https://docs.astral.sh/uv/) - installed automatically if missing.
set -euo pipefail

GITLEAKS_VERSION="${GITLEAKS_VERSION:-8.30.1}"
OSV_VERSION="${OSV_VERSION:-2.8.1}"
PR_AGENT_SPEC="${PR_AGENT_SPEC:-git+https://github.com/JWEB0689/pr-agent}"
BIN="${HOME}/.local/bin"
mkdir -p "${BIN}"
export PATH="${BIN}:${PATH}"

if ! command -v uv >/dev/null 2>&1; then
  curl -LsSf https://astral.sh/uv/install.sh | sh
fi

os="$(uname -s | tr '[:upper:]' '[:lower:]')"
arch="$(uname -m)"
case "${arch}" in
  x86_64 | amd64) gl_arch="x64"; osv_arch="amd64" ;;
  arm64 | aarch64) gl_arch="arm64"; osv_arch="arm64" ;;
  *) echo "unsupported architecture: ${arch}" >&2; exit 1 ;;
esac

echo "Installing Python-based tools..."
for tool in semgrep bandit ruff; do
  uv tool install --quiet --upgrade "${tool}"
done
uv tool install --quiet --upgrade --python 3.12 "${PR_AGENT_SPEC}"

echo "Installing gitleaks ${GITLEAKS_VERSION}..."
tmp="$(mktemp -d)"
trap 'rm -rf "${tmp}"' EXIT
curl -fsSL "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_${os}_${gl_arch}.tar.gz" \
  | tar -xz -C "${tmp}" gitleaks
install -m 0755 "${tmp}/gitleaks" "${BIN}/gitleaks"

echo "Installing osv-scanner ${OSV_VERSION}..."
curl -fsSL -o "${BIN}/osv-scanner" \
  "https://github.com/google/osv-scanner/releases/download/v${OSV_VERSION}/osv-scanner_${os}_${osv_arch}"
chmod 0755 "${BIN}/osv-scanner"

if command -v npm >/dev/null 2>&1; then
  echo "Installing eslint and @typescript-eslint/parser..."
  ESLINT_DIR="${HOME}/.local/lib/full-repo-scanner-eslint"
  mkdir -p "${ESLINT_DIR}"
  npm install --prefix "${ESLINT_DIR}" --no-audit --no-fund --silent eslint @typescript-eslint/parser
  ln -sf "${ESLINT_DIR}/node_modules/.bin/eslint" "${BIN}/eslint"
else
  echo "Note: npm not found; skipping ESLint installation."
fi

echo "Done. Make sure ${BIN} is on your PATH."
