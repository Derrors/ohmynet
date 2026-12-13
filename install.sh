#!/bin/sh
# A source checkout does not carry release signing keys or a verified release target.
# Official GitHub Releases ship a generated standalone install.sh (built by tools/release)
# with pinned publisher identity and Ed25519 public keys.
cat >&2 <<'HELP'
This install.sh in the source tree is a placeholder and cannot install ohmynet directly.

Download the generated install.sh from an official signed Release, or build a local
signed test bundle with:
  go run ./tools/release --version v0.1.0 --key <ed25519-key.pem> --out <dir>
  sudo sh <dir>/install.sh --from-dir <dir>

See docs/deploy.md for installation instructions.
HELP
exit 1
