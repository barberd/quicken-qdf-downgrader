# Quicken QDF record-format timeline (2010–2017)

A year-by-year summary of how records in the Quicken for Windows `.QDF` data file changed from
Quicken 2010 through 2017. Record types are written in hex (e.g. `0x0a3`). Sizes are the fixed
record width in bytes.

The file carries a stored format version (`0x0MMm0001`): 2010 = `0x01000001`, 2011 = `0x01100001`,
2012 = `0x01200001`, 2013 = `0x01300001`, 2014 = `0x01400001`, 2015 = `0x01500001`, and 2016 =
`0x01600001`. **2017 uses the same version and record layout as 2016**, so there is no 2016→2017
format difference.

Most changes are additive: a record simply grew, with the new bytes appended to the end
(zero-filled, or filled from a related record). A few changes widened an existing 16-bit field to
32 bits, and one inserted a field. These are noted explicitly.

---

## 2010 (baseline)

The baseline for this timeline. Core record types already present: accounts (`0x0a3` and family),
register transactions (`0x0f7`) and their companion bodies (`0x0f8`), securities (`0x0f2`),
scheduled transactions (`0x0fc`/`0x105`), split lines (`0x0b3`), the name catalog (`0x080`), and
the string pool (`0x000`).

Memorized transactions did **not yet exist in their modern form**; pre-2011 files carried an older
single-record representation (`0x0f1`).

## 2011

- **Memorized transactions reworked.** The old single `0x0f1` record was replaced by a
  three-record family: `0x106` (the memorized transaction), `0x107` (its companion body), and
  `0x10f` (flags / QuickFill rules).
- `0x106` memorized transaction introduced at 195 bytes.
- `0x105` scheduled-transaction body introduced at 256 bytes.

## 2012

- **`0x080` name catalog:** a 4-byte field was inserted near offset `0x2c0` (the only mid-record
  field insertion in this period). Record width is otherwise unchanged.
- `0x0a3` account: 250 bytes.
- `0x0a7` FI/online (bank ID): 150 bytes.
- `0x0ae` FI id: 179 bytes.
- `0x0f7` register transaction / `0x0fc` scheduled row / `0x106` memorized: 195 bytes.
- `0x0f8` register companion: 344 bytes.
- `0x0f2` security: 358 bytes.
- `0x0c6` paycheck: 1921 bytes; `0x0cb` loan: 1936 bytes.

## 2013

Broadest set of changes in the period.

- `0x0a3` account: 250 → **270** (appended).
- `0x0a7` FI/online: 150 → **158** (appended).
- `0x0ae` FI id: 179 → **191** (appended).
- `0x0f8` register companion: 344 → **360** (appended). Same growth for the companion-body family
  `0x0fd`, `0x107`, `0x135`.
- `0x086` FITID→reference, `0x08e` downloaded payee, `0x13c` canonical downloaded transaction:
  944 → **961** (appended).
- `0x0c6` paycheck: 1921 → **2561**, and its child `0x0ee`: 1838 → **2478**. The growth is an
  embedded per-element array whose element stride went 57 → 77 bytes. The extra 20 bytes are a gap
  inserted **inside** each element (not appended): each element's back half shifts up by 20, so the
  change is a per-element field insertion rather than a tail append.
- `0x0cb` loan: 1936 → **2556**; two 16-bit fields near offset `0x79` were **widened to 32 bits**.
- `0x125` payee latest-register-date: a 16-bit field was **widened to 32 bits**.
- `0x099`: 34 → 36 (appended).
- `0x039` (large internal record): 2214 → 2854 (appended).

## 2014

- `0x0a3` account: 270 → **274** (appended).
- `0x0f7` register transaction: 195 → **211** (appended). Same growth for the register-row family
  `0x0fc` scheduled row, `0x106` memorized, and `0x134` (the index for `0x13c`).
- `0x0cb` loan: 2556 → **2560** (appended).

## 2015

- `0x0f2` security: 358 → **390** (appended).

No other record-width changes.

## 2016

- `0x0a7` FI/online (bank ID): 158 → **266** (appended; the largest single growth, +108 bytes).
- `0x105` scheduled-transaction body: 256 → **278** (appended).
- `0x0c2` scheduled-transaction sidecar: 2058 → 2059 (appended).

## 2017

Same version code and record layout as 2016. No format changes. (One internal account-child
record, `0x0ab`, differs in a build-specific way but is not part of the shared layout.)

---

## Change types, summarized

| Change type | Meaning | Reversible on downgrade? |
|---|---|---|
| Appended (zero-filled) | New fields added to the end of a record | Yes — truncate to the older size |
| Appended (filled from a related record) | New tail copied from a parent/related record | Yes — truncate (the data still lives in the source record) |
| Field widened (16→32 bit) | An existing field grew, shifting the tail | Yes — re-narrow and pull the tail back |
| Field inserted (`0x080`, 2012) | A 4-byte field inserted mid-record at offset 0x2c0 | Yes — remove the inserted bytes and pull the tail back down |
| Per-element array grew (`0x0c6`/`0x0ee` paycheck, 2013) | 20-byte gap inserted inside each array element (stride 57→77) | Yes — drop the gap from each element and pull its back half down |
| Record family reworked (`0x0f1`→`0x106`/`0x107`/`0x10f`, 2011) | A record type replaced by several | No — not reversible below 2011; memorized transactions lost |

