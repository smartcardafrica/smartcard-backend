#!/usr/bin/env bash

# Prints a random 256-bit key encoded as base64url without padding.
#
# Usage:
#     ./scripts/generate-key.sh
#
# Use a different key for each purpose and each environment
# (CRYPTO_ENVELOPE_KEYS, CRYPTO_LOOKUP_KEY).

set -euo pipefail

openssl rand 32 | openssl base64 -A | tr '+/' '-_' | tr -d '='
echo