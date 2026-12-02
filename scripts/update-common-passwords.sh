#!/usr/bin/env bash

# Regenerates crates/domain/data/common-passwords.txt.
#
# Source: SecLists (MIT License), xato-net 1,000,000 most common
# passwords, pinned to a commit and verified by checksum.
#
# Only entries the length policy would otherwise accept are kept
# (15 to 128 characters). Shorter entries are already rejected by
# the 15-character minimum, so keeping them would add no protection.

set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

COMMIT="c4a05c45d5d2120bad53a2e9decdb860b0b516d3"
SOURCE_PATH="Passwords/Common-Credentials/xato-net-10-million-passwords-1000000.txt"
SOURCE_SHA256="424a3e03a17df0a2bc2b3ca749d81b04e79d59cb7aeec8876a5a3f308d0caf51"
OUTPUT_SHA256="cbdc28a68ea4bc20d214755fb333d816c55ceada6cc3da3bd9b70ecea42aead0"

TARGET="crates/domain/data/common-passwords.txt"
WORKDIR="$(mktemp -d)"

trap 'rm -rf "$WORKDIR"' EXIT

curl --fail --silent --show-error --location \
    --output "$WORKDIR/source.txt" \
    "https://raw.githubusercontent.com/danielmiessler/SecLists/${COMMIT}/${SOURCE_PATH}"

echo "${SOURCE_SHA256}  $WORKDIR/source.txt" | sha256sum --check --quiet

LC_ALL=C awk 'length($0) >= 15 && length($0) <= 128' "$WORKDIR/source.txt" \
    | tr -d '\r' \
    | LC_ALL=C tr '[:upper:]' '[:lower:]' \
    | LC_ALL=C grep -v '[[:cntrl:]]' \
    | LC_ALL=C sort -u \
    > "$WORKDIR/common-passwords.txt"

echo "${OUTPUT_SHA256}  $WORKDIR/common-passwords.txt" | sha256sum --check --quiet

mkdir -p "$(dirname "$TARGET")"
cp "$WORKDIR/common-passwords.txt" "$TARGET"

echo "Wrote $(wc -l < "$TARGET") entries to $TARGET"