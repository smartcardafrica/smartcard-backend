# SmartCard — NTAG216 programming instructions for the supplier

These instructions go with the supplier file of a batch
(`smartcard-B-00001.csv`). One line per card:

    serial_number,nfc_url,qr_url,nfc_pwd,nfc_pack,uid
    SC-000001,https://tap.smartcardafrica.online/c/<token>/n,https://tap.smartcardafrica.online/c/<token>/q,1A2B3C4D,5E6F,

## Chip

- NXP NTAG216 (888 bytes of user memory). No other chip.
- One chip per line of the file, in the order of `serial_number`.

## 1. NDEF message (write it first)

- Keep the factory capability container (page 03h = `E1 10 6D 00`).
- From page 04h: one NDEF message TLV (`03`, length) followed by the
  terminator TLV (`FE`).
- The message holds a single record: NFC Forum well-known type `U`
  (URI), short record, MB = ME = 1 (header `D1`, type length `01`,
  type `55`).
- URI identifier code `0x04` (`https://`) followed by the rest of
  `nfc_url`, exactly as written in the file (lowercase, no trailing
  slash, nothing added). The record payload is 58 bytes: far below the
  888 bytes of the chip.
- Do not add another record, a text record or an application record.

Write the NDEF message before the protection below: once AUTH0 is set,
writing requires the password.

## 2. Write protection (configuration pages E3h to E6h)

| Page | Field                | Value                                                                                      |
| ---- | -------------------- | ------------------------------------------------------------------------------------------ |
| E5h  | PWD (4 bytes)        | `nfc_pwd` of the line (8 hexadecimal digits)                                               |
| E6h  | PACK (bytes 0 and 1) | `nfc_pack` of the line (4 hexadecimal digits); bytes 2 and 3 = `00`                        |
| E3h  | AUTH0 (byte 3)       | `04` (protection from the first user page)                                                 |
| E4h  | ACCESS (byte 0)      | `00`: PROT = 0 (reading stays free, writing needs the password), CFGLCK = 0, AUTHLIM = 000 |

A page is written 4 bytes at a time: read pages E3h and E4h first and
change only the bytes above (bytes 0 to 2 of E3h keep their factory
value, `04 00 00` on a blank chip).

Write PWD and PACK first, then ACCESS, then AUTH0 last: once AUTH0 is
set, writing requires the password.

**Do not:**

- set PROT = 1: phones must read the card without a password;
- set CFGLCK = 1 (permanent lock of the configuration);
- set AUTHLIM to a value other than 000 (a limit lets anyone block the
  chip for ever with wrong passwords);
- set the static or dynamic lock bits (permanent read-only memory);
- use the same password for several cards.

## 3. QR code

- Content: `qr_url` of the line, exactly (byte mode).
- Error correction level M or Q, quiet zone of at least 4 modules.
- Dark modules on a light background, contrast as high as possible.

## 4. Quality control (each card)

1. Read the chip with an NFC phone (Android and iPhone): the browser
   opens `nfc_url`.
2. Scan the QR code with a phone camera: the browser opens `qr_url`.
3. Try to write the chip without the password: the write must fail.
4. Authenticate with `nfc_pwd` (PWD_AUTH): the chip must answer
   `nfc_pack`.
5. Fill the `uid` column with the 7-byte UID of the chip
   (14 hexadecimal digits) and send the file back.

Before the full production, send 3 programmed sample cards for
validation by SmartCard.

## 5. Confidentiality

The file contains the write passwords of the cards. Do not share it,
publish it or reuse it for another order. Delete it once the batch is
delivered and accepted.
