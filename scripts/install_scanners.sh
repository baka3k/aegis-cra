#!/usr/bin/env bash
set -euo pipefail

# Install or audit security scanners by group:
#   core      : trivy, gitleaks, osv-scanner, semgrep (for security_suite.scan)
#   extended  : checkov, kubescape, zizmor, actionlint, cppcheck, cosign, codeql
#   pentest   : nuclei, ffuf, nmap, zap (active verification, gated by security_suite.roe_guard)
#   all       : core + extended + pentest

CORE_TOOLS=(trivy gitleaks osv-scanner semgrep)
EXTENDED_TOOLS=(checkov kubescape zizmor actionlint cppcheck cosign codeql)
PENTEST_TOOLS=(nuclei ffuf nmap zap)

MODE="check"
GROUP="all"

usage() {
  cat <<'EOF'
Usage: scripts/install_scanners.sh [--check] [--group core|extended|pentest|all]

Options:
  --check                  Only report installed vs missing scanners (default)
  --group <name>           Install (or check) a specific group: core, extended, pentest, all
  -h, --help               Show this help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --check)
      MODE="check"
      shift
      ;;
    --group)
      if [[ $# -lt 2 ]]; then
        echo "ERROR: --group requires a value (core|extended|pentest|all)" >&2
        exit 2
      fi
      GROUP="$2"
      if [[ "$MODE" == "check" ]]; then
        MODE="install"
      fi
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "ERROR: unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

case "$GROUP" in
  core)     TARGETS=("${CORE_TOOLS[@]}") ;;
  extended) TARGETS=("${EXTENDED_TOOLS[@]}") ;;
  pentest)  TARGETS=("${PENTEST_TOOLS[@]}") ;;
  all)      TARGETS=("${CORE_TOOLS[@]}" "${EXTENDED_TOOLS[@]}" "${PENTEST_TOOLS[@]}") ;;
  *)
    echo "ERROR: invalid group '$GROUP' (choose from: core, extended, pentest, all)" >&2
    exit 2
    ;;
esac

tool_installed() {
  local tool="$1"
  if command -v "$tool" >/dev/null 2>&1; then
    return 0
  fi
  if [[ "$tool" == "zap" ]]; then
    if command -v zap.sh >/dev/null 2>&1 || [[ -d "/Applications/ZAP.app" ]]; then
      return 0
    fi
  fi
  return 1
}

check_group() {
  local label="$1"
  shift
  local missing=0
  echo "=== Group: $label ==="
  for tool in "$@"; do
    if tool_installed "$tool"; then
      echo "  [OK]   $tool"
    else
      echo "  [MISS] $tool"
      missing=$((missing + 1))
    fi
  done
  return "$missing"
}

brew_formula_for() {
  case "$1" in
    trivy)       echo "trivy" ;;
    gitleaks)    echo "gitleaks" ;;
    osv-scanner) echo "osv-scanner" ;;
    semgrep)     echo "semgrep" ;;
    checkov)     echo "checkov" ;;
    kubescape)   echo "kubescape" ;;
    zizmor)      echo "zizmor" ;;
    actionlint)  echo "actionlint" ;;
    cppcheck)    echo "cppcheck" ;;
    cosign)      echo "cosign" ;;
    codeql)      echo "cask:codeql" ;;
    nuclei)      echo "nuclei" ;;
    ffuf)        echo "ffuf" ;;
    nmap)        echo "nmap" ;;
    zap)         echo "cask:zap" ;;
    *)           echo "" ;;
  esac
}

install_tools() {
  if ! command -v brew >/dev/null 2>&1; then
    echo "ERROR: Homebrew (brew) is required for automatic installation on macOS." >&2
    echo "Install missing tools manually using your OS package manager or official releases." >&2
    exit 1
  fi

  for tool in "$@"; do
    if tool_installed "$tool"; then
      echo "[skip] $tool is already installed."
      continue
    fi
    local pkg
    pkg="$(brew_formula_for "$tool")"
    if [[ -z "$pkg" ]]; then
      echo "[warn] No installer mapping for $tool" >&2
      continue
    fi
    echo "[install] $tool ($pkg)..."
    if [[ "$pkg" == cask:* ]]; then
      brew install --cask "${pkg#cask:}"
    else
      brew install "$pkg"
    fi
  done
}

if [[ "$MODE" == "check" ]]; then
  total_missing=0
  if [[ "$GROUP" == "all" ]]; then
    check_group "core (security_suite.scan)" "${CORE_TOOLS[@]}" || total_missing=$((total_missing + $?))
    check_group "extended (IaC / CI / firmware / provenance)" "${EXTENDED_TOOLS[@]}" || total_missing=$((total_missing + $?))
    check_group "pentest (active verification via roe_guard)" "${PENTEST_TOOLS[@]}" || total_missing=$((total_missing + $?))
  else
    check_group "$GROUP" "${TARGETS[@]}" || total_missing=$((total_missing + $?))
  fi
  echo "=== Summary: $total_missing missing ==="
  if [[ "$total_missing" -gt 0 ]]; then
    echo "Run: scripts/install_scanners.sh --group core|extended|pentest|all"
  fi
  exit 0
fi

install_tools "${TARGETS[@]}"
echo "=== Post-install check ==="
check_group "$GROUP" "${TARGETS[@]}" || true
