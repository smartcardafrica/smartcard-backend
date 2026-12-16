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

Validated on 15 December 2026: workspace tests (336 passed, the 7
PostgreSQL suites ignored without a database), Clippy, then the 7
PostgreSQL suites on PostgreSQL 16 with the production roles and
grants. Live recipe: CLI refusal of a wrong `--base-url`, batch
`issue-card-batch` with the right one (CSV mode 0600, never
overwritten, audited as `SYSTEM`), `export-card-batch`, public
resolution (`pending_activation`, unknown token 404, `no-store`),
administration routes refused without a session, logs free of tokens
and passwords. The staff routes were exercised with curl on
13 December 2026.

Follow-up before handing out the pilot cards: `tap.smartcardafrica.online`
must answer `/c/{token}/{channel}` (Tap zone).
