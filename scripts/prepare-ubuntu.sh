#!/usr/bin/env bash
# Read-only inventory by default. --install-missing opts into Ubuntu packages / rustup components.
set -euo pipefail
cd -- "$(dirname -- "$0")/.."
case "${1:---check}" in
  --check) install=0 ;;
  --install-missing) install=1 ;;
  *) echo "Usage: bash scripts/prepare-ubuntu.sh [--check|--install-missing]" >&2; exit 2 ;;
esac
if (( $# > 1 || EUID == 0 )); then
  echo 'Запускай как обычный пользователь. sudo нужен только для установки пакетов.' >&2
  exit 2
fi
if [[ -x "${CARGO_HOME:-$HOME/.cargo}/bin/rustup" ]]; then
  export PATH="${CARGO_HOME:-$HOME/.cargo}/bin:$PATH"
fi
has() { command -v "$1" >/dev/null 2>&1; }
packages=()
has git || packages+=(git)
if ! has cc || ! has make || ! has ld; then packages+=(build-essential); fi
use_rustup=0
if has rustup; then
  use_rustup=1
else
  has rustc || packages+=(rustc)
  has cargo || packages+=(cargo)
  has rustfmt && has cargo-fmt || packages+=(rustfmt)
  has cargo-clippy || packages+=(rust-clippy)
fi
if (( ${#packages[@]} > 0 )); then
  printf 'Нужны пакеты Ubuntu: %s\n' "${packages[*]}"
  if (( !install )); then
    echo 'Для установки запусти bash scripts/prepare-ubuntu.sh --install-missing'
    exit 1
  fi
  if [[ ! -r /etc/os-release ]] || ! grep -Eq '^ID="?ubuntu"?$' /etc/os-release; then
    echo 'Автоматическая установка apt предусмотрена только для Ubuntu.' >&2
    exit 1
  fi
  sudo apt-get update
  sudo apt-get install --no-remove "${packages[@]}"
fi
if (( use_rustup )); then
  if ! rustup run stable rustc --version >/dev/null 2>&1; then
    if (( !install )); then echo 'Нужен rustup toolchain install stable --profile minimal --component rustfmt --component clippy'; exit 1; fi
    rustup toolchain install stable --profile minimal --component rustfmt --component clippy
  fi
  if ! rustup run stable cargo fmt --version >/dev/null 2>&1 || ! rustup run stable cargo clippy --version >/dev/null 2>&1; then
    if (( !install )); then echo 'Нужен rustup component add --toolchain stable rustfmt clippy'; exit 1; fi
    rustup component add --toolchain stable rustfmt clippy
  fi
  export RUSTUP_TOOLCHAIN=stable
fi
git --version
cc --version | sed -n '1p'
rustc --version
cargo --version
cargo fmt --version
cargo clippy --version
echo 'Инструменты доступны. Эта проверка не запускает VPN и не проверяет сетевую защиту.'
