#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
START_PWD="$(pwd)"
unset CARGO_TARGET_DIR

abs_cfg() {
  local c="$1"
  if [[ "$c" == /* ]]; then
    echo "$c"
  elif [[ -f "$START_PWD/$c" ]]; then
    echo "$START_PWD/$c"
  elif [[ -f "$ROOT/$c" ]]; then
    echo "$ROOT/$c"
  else
    echo "$ROOT/$c"
  fi
}

cd "$ROOT"
cargo build -q
BIN="$ROOT/target/debug/myssh"

if [[ "${1:-}" == "server" ]]; then
  shift
  CFG="$(abs_cfg "${1:-server.toml}")"
  if [[ $# -gt 0 ]]; then shift; fi
  if [[ ! -f "$CFG" ]]; then
    echo "missing $CFG — copy server.example.toml to server.toml and edit" >&2
    exit 1
  fi
  exec "$BIN" server "$CFG" "$@"
fi

CFG="$(abs_cfg client.toml)"
if [[ $# -gt 0 && ( "$1" == *.toml || -f "$1" || -f "$START_PWD/$1" || -f "$ROOT/$1" ) ]]; then
  CFG="$(abs_cfg "$1")"
  shift
fi
if [[ ! -f "$CFG" ]]; then
  echo "missing $CFG — copy client.example.toml to client.toml and edit" >&2
  exit 1
fi
exec "$BIN" "$CFG" "$@"
