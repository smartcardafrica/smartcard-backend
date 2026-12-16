# ADR — Card Batches, Public Tokens and Supplier File

## Status

Accepted (LOT-05.0, 13 December 2026).

## Context

A first batch of 50 to 100 NTAG216 cards must be ordered before the
Store API, the production deployment (LOT-06) and the activation flow
(LOT-08). The supplier programs the chips, protects them and prints the
QR codes; SmartCard must therefore produce, before any other card
feature exists, the permanent URL of every card and the secrets the
supplier needs. A URL written in a chip or printed in a QR code can
never be changed once the card is delivered.

## Decisions

1. **Domain.** Card URLs use the dedicated origin
   `https://tap.smartcardafrica.online` (`CARDS_PUBLIC_BASE_URL`),
   independent of the hosting of the showcase site. The domain must be
   renewed for several years. Each batch stores the origin it was
   created with (`inventory.batches.public_base_url`): changing the
   configuration only affects later batches.
2. **URL format.** `<origin>/c/<token>/n` in the chip (one NDEF URI
   record) and `<origin>/c/<token>/q` in the QR code. The channel
   letters `n` and `q` are frozen. No OLP fragment in the pilot: the
   OLP format waits for its normative specification (LOT-09).
3. **Public token.** 26 lowercase base32 characters (`[a-z2-7]`), 130
   bits from the operating system CSPRNG, immutable (no `UPDATE`
   privilege), unique and never reused (rows are never deleted; a
   cancelled batch revokes its cards). The token identifies a card; it
   is not a secret and never authorizes anything by itself.
4. **Serial numbers.** `SC-000001`... for quality control and support
   only; never used to resolve a card.
5. **Write protection.** Each card receives its own random PWD (4
   bytes) and PACK (2 bytes), encrypted with the dedicated NFC keyring
   (`CRYPTO_NFC_KEYS`, XChaCha20-Poly1305, context
   `smartcard/nfc-password/v1`, bound to the card identifier) in
   `identity.card_secrets`, apart from the card row. Chip configuration
   checked against the NXP NTAG213/215/216 datasheet: AUTH0 = 04h,
   PROT = 0 (reading stays free), CFGLCK = 0, AUTHLIM = 000b, no lock
   bit. Locking the memory for ever would prevent the OLP data of
   LOT-09.
6. **Supplier file.** SmartCard imposes no supplier format and proposes
   a CSV: `serial_number,nfc_url,qr_url,nfc_pwd,nfc_pack,uid`, the
   `uid` column filled by the supplier. It is the only place where the
   passwords appear in clear: export requires the permission
   `cards.supplier_file.export`, a reason and, for staff, a second
   factor proven within 5 minutes; every export is audited. The CLI
   writes it with mode 0600 and never overwrites a file.
7. **Activation codes.** Never sent to the supplier. They are generated
   by SmartCard at activation time (LOT-08). Deliberate deviation from
   API-SPECIFICATION §11, which listed them in the provisioning export.
8. **Supplier and reception.** The supplier name is free text on the
   batch. Supplier directory, stock reception and import of the UIDs
   returned by the supplier come with LOT-10.
9. **Public resolution.** `GET /api/v1/public/cards/{token}` returns
   the public state of a card (never cached, no personal data) so the
   Tap zone can show "card awaiting activation" before LOT-08.
10. **Operator CLI.** `issue-card-batch` and `export-card-batch` run
    the same use cases without a staff session, audited as `SYSTEM`.
    `--base-url` must repeat `CARDS_PUBLIC_BASE_URL`, a guard against
    producing permanent URLs with the wrong environment file.

## Consequences

- The production database does not exist yet: the pilot batch is
  generated on the local database with an NFC key kept as the future
  production key. The CSV and a backup of `inventory.batches`,
  `identity.cards` and `identity.card_secrets` are kept and migrated
  to production in LOT-06.
- `tap.smartcardafrica.online` must answer `/c/{token}/{channel}`
  before the pilot cards are handed out, at least with a page that
  calls `GET /public/cards/{token}` (Tap zone of the web application).
- Losing the NFC key makes the stored passwords unreadable: the chips
  stay readable but can no longer be rewritten. The key is backed up
  separately from the database.
- A re-encryption tool for NFC keys (same pattern as the MFA keys) is
  still to be written before the first rotation.
- Cards of the pilot are for tests, not for sale, until LOT-08.