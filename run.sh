#!/usr/bin/env bash
# =============================================================================
# OmniSink — Linux / macOS build & run script
# =============================================================================
# Usage:
#   ./run.sh                        # compile & run (falls back to port 5353)
#   sudo ./run.sh                   # compile & run on privileged port 53
#   ./run.sh --dns-port 5353 --web-port 9090
#   ./run.sh --upstream 9.9.9.9    # use Quad9 as primary upstream resolver
# =============================================================================

set -euo pipefail

# ── Colour helpers ────────────────────────────────────────────────────────────
RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
CYAN='\033[0;36m'; BOLD='\033[1m'; RESET='\033[0m'

echo -e "${CYAN}${BOLD}"
echo "  ██████╗ ███╗   ███╗███╗   ██╗██╗███████╗██╗███╗   ██╗██╗  ██╗"
echo " ██╔═══██╗████╗ ████║████╗  ██║██║██╔════╝██║████╗  ██║██║ ██╔╝"
echo " ██║   ██║██╔████╔██║██╔██╗ ██║██║███████╗██║██╔██╗ ██║█████╔╝ "
echo " ██║   ██║██║╚██╔╝██║██║╚██╗██║██║╚════██║██║██║╚██╗██║██╔═██╗ "
echo " ╚██████╔╝██║ ╚═╝ ██║██║ ╚████║██║███████║██║██║ ╚████║██║  ██╗"
echo "  ╚═════╝ ╚═╝     ╚═╝╚═╝  ╚═══╝╚═╝╚══════╝╚═╝╚═╝  ╚═══╝╚═╝  ╚═╝"
echo -e "${RESET}"
echo -e "${BOLD}  Policy-Driven DNS Sinkhole & Multi-Category Network Security Gateway${RESET}"
echo ""

# ── Check Java ────────────────────────────────────────────────────────────────
if ! command -v java &>/dev/null; then
  echo -e "${RED}[ERROR] 'java' not found. Please install JDK 17+ and ensure it is on your PATH.${RESET}"
  exit 1
fi
if ! command -v javac &>/dev/null; then
  echo -e "${RED}[ERROR] 'javac' not found. Please install JDK 17+ (not just the JRE).${RESET}"
  exit 1
fi

JAVA_VER=$(java -version 2>&1 | awk -F '"' '/version/ {print $2}' | cut -d'.' -f1)
if [ "${JAVA_VER:-0}" -lt 17 ] 2>/dev/null; then
  echo -e "${YELLOW}[WARN] Detected Java ${JAVA_VER}. OmniSink requires Java 17+. Attempting anyway...${RESET}"
fi
echo -e "${GREEN}[OK] Java ${JAVA_VER} found at: $(which java)${RESET}"

# ── Prepare directories ───────────────────────────────────────────────────────
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC_DIR="$SCRIPT_DIR/src/main/java"
RES_DIR="$SCRIPT_DIR/src/main/resources"
OUT_DIR="$SCRIPT_DIR/target/classes"
LISTS_DIR="$SCRIPT_DIR/lists"

mkdir -p "$OUT_DIR"
mkdir -p "$LISTS_DIR"

# ── Compile ───────────────────────────────────────────────────────────────────
echo -e "${CYAN}[Build] Compiling Java sources...${RESET}"

# Collect all .java files
SOURCES=$(find "$SRC_DIR" -name "*.java" | tr '\n' ' ')

if [ -z "$SOURCES" ]; then
  echo -e "${RED}[ERROR] No .java source files found in $SRC_DIR${RESET}"
  exit 1
fi

# shellcheck disable=SC2086
javac \
  --release 17 \
  -d "$OUT_DIR" \
  $SOURCES

echo -e "${GREEN}[Build] Compilation successful. Classes in: target/classes${RESET}"

# ── Copy web resources ────────────────────────────────────────────────────────
echo -e "${CYAN}[Build] Copying web resources...${RESET}"
if [ -d "$RES_DIR" ]; then
  cp -r "$RES_DIR"/* "$OUT_DIR"/
  echo -e "${GREEN}[Build] Resources copied to: target/classes${RESET}"
fi

# ── Port 53 notice ────────────────────────────────────────────────────────────
if [ "$(id -u)" -ne 0 ]; then
  echo ""
  echo -e "${YELLOW}[NOTE] Running as non-root user.${RESET}"
  echo -e "${YELLOW}       OmniSink will attempt port 53 first, then fall back to port 5353.${RESET}"
  echo -e "${YELLOW}       To use port 53, run: sudo ./run.sh${RESET}"
  echo ""
fi

# ── Upstream default (Hybrid Tier 2: Cloudflare Security 1.1.1.3) ────────────
HAS_UPSTREAM=0
for arg in "$@"; do
  if [ "$arg" = "--upstream" ]; then
    HAS_UPSTREAM=1
    break
  fi
done

DEFAULT_UPSTREAM=""
if [ "$HAS_UPSTREAM" -eq 0 ]; then
  DEFAULT_UPSTREAM="--upstream 1.1.1.3"
fi

# ── Run ───────────────────────────────────────────────────────────────────────
echo -e "${CYAN}[Run] Starting OmniSink...${RESET}"
echo -e "${CYAN}      Working directory: $SCRIPT_DIR${RESET}"
echo ""

cd "$SCRIPT_DIR"

# shellcheck disable=SC2086
exec java \
  -cp "$OUT_DIR" \
  com.omnisink.Main \
  $DEFAULT_UPSTREAM \
  "$@"
