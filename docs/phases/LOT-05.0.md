# LOT-05.0 — Card Batches and Supplier File

## Objective

Produce the URLs and write passwords of a first batch of NTAG216 cards
for the supplier, with the administration endpoints of the future
dashboard, and answer the public resolution of a card.

## Scope

- Migration `0008_create_card_batches.sql`: `inventory.batches`
  (reference `B-00001`, frozen URL origin, ISSUED / ORDERED / RECEIVED /
  CANCELLED), `identity.cards` (public token, serial number, card
  lifecycle states, irreversible revocation trigger),
  `identity.card_secrets` (encrypted PWD and PACK), minimal API
  privileges, permissions `inventory.read`, `cards.read.staff`,
  `cards.supplier_file.export`.
- Domain: `cards` (`PublicCardToken`, `CardStatus`,
  `PublicCardStatus`, `PublicBaseUrl`, `CardChannel`), `inventory`
  (`BatchStatus`, `TagType`, `SupplierName`, `BatchNotes`), typed
  identifiers `BatchId` and `CardId`, permissions checked by the code.
- Infrastructure: `cards` (`CardBatches` use cases, `Initiator`,
  `NfcWritePassword`, `SupplierFile`), NFC keyring context.
- API: configuration `CARDS_PUBLIC_BASE_URL`, `CRYPTO_NFC_KEYS`,
  `CRYPTO_NFC_ACTIVE_KEY_ID`; routes under `/api/v1/admin/batches` and
  `GET /api/v1/public/cards/{token}`; OpenAPI tags `admin-cards` and
  `public-cards`.
- CLI: `issue-card-batch` and `export-card-batch`.
- Documentation: `docs/commands.md` §18, supplier instructions
  `docs/suppliers/ntag216-programming.md`, ADR-LOT05.0.

## Decisions (13 December 2026)

See `docs/adr/ADR-LOT05.0-card-issuance.md`: URL format and frozen
channel letter, token format, per-card write password and chip
configuration, supplier file, activation codes deferred to LOT-08,
supplier directory and reception deferred to LOT-10.

## Deferred

- Activation codes, card assignment to profiles, other transitions
  (LOT-08).
- Batch reception, supplier directory, stock (LOT-10).
- Import of the UIDs returned by the supplier (LOT-10).
- Re-encryption tool for NFC keys (same pattern as MFA keys).
- OLP data in the chips (LOT-09, after the normative specification).

## Validation

    cargo fmt --all -- --check
    cargo check --workspace --all-targets --all-features --locked
    cargo test --workspace --all-targets --all-features --locked
    cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
    ./scripts/test-database.sh

`scripts/test-database.sh` now also runs `card_batches`.

## Status

Compiled and tested by the authoring environment on 13 December 2026:
workspace tests, Clippy, the seven PostgreSQL suites on PostgreSQL 16
with the production roles and grants (`card_batches` also re-run on
the same database); live recipe (staff routes with curl, idempotent
replay, supplier file headers and CSV, public resolution, permission
refusals, cancellation, CLI with a wrong and the right `--base-url`,
file mode 0600, no overwrite, logs free of tokens and passwords).
Pending: `test-database.sh` with Docker and manual validation.