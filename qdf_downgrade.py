#!/usr/bin/env python3
#
# qdf_downgrade.py -- change the stored product-version stamp in a Quicken QDF data file.
# Copyright (C) 2026  Don Barber
#
# This program is free software: you can redistribute it and/or modify it under
# the terms of the GNU General Public License as published by the Free Software
# Foundation, either version 3 of the License, or (at your option) any later version.
#
# This program is distributed in the hope that it will be useful, but WITHOUT ANY
# WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR A
# PARTICULAR PURPOSE.  See the GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License along with
# this program.  If not, see <https://www.gnu.org/licenses/>.
#
"""
qdf_downgrade.py -- rewrite the product-version stamp inside a Quicken QDF (v6) data file so an
older Quicken will open it.

A Quicken data file records which Quicken version wrote it. When a newer Quicken opens an older
file it offers to convert it; when an older Quicken opens a newer file it refuses ("file was
created by a newer version"). This tool rewrites that one stored version value so an older
Quicken will accept the file.

It writes a NEW file (it never changes your original). Only the version stamp is rewritten; no
records are converted.

NO GUARANTEES -- DATA LOSS IS POSSIBLE. This script only overwrites the stored version so a lower
Quicken will open the file. Nothing converts the records: Quicken has no downgrade logic, so the
older Quicken just opens the file and reads the records as they are. Records stored in a newer
format than the older Quicken understands may be lost or corrupted. Back up your original first,
and after
opening the new file in Quicken immediately run File -> File Operations -> Validate and Repair.
Only v6-envelope .QDF files are supported (Quicken 2010 and later).

Usage:
    python qdf_downgrade.py "My Data.QDF" 2013
    python qdf_downgrade.py "My Data.QDF"          (lists known target versions)

On Windows you can also drag a .QDF file onto this script, then type the target version when asked.

Requires Python 3 and two small packages:  pip install pycryptodome olefile
See README for step-by-step install instructions.
"""

import struct, sys, os

try:
    from Crypto.Cipher import ARC2, AES
except ImportError:
    try:
        from Cryptodome.Cipher import ARC2, AES
    except ImportError:
        print("\nMissing required package 'pycryptodome'.")
        print("Install it with:  pip install pycryptodome olefile\n")
        input("Press Enter to close...")
        sys.exit(1)

import hashlib

PS = 0x1010
# Fallback only. The version offset is normally resolved structurally (see _version_offset);
# this fixed value is where it has always landed in practice (page 6, +0x3c) and is used only
# if the structural walk cannot complete.
VERSION_OFFSET = 0x609C


# =====================================================================================
#  Known Quicken product-version codes  (the u32 stored at the version offset)
#
#  This table is STAGED and intentionally minimal. The stored value is a little-endian u32
#  of the form 0xHHHHLLLL (a high "major" word and a low "minor/sub-revision" word). The
#  mapping of code -> calendar year is irregular.
#
#  Version-gate codes (cmp against this constant; the file opens if its stored version <= this
#  value, and is rejected as "too new" otherwise):
#    Quicken 2010 -> 0x01000001
#    Quicken 2011 -> 0x01100001
#    Quicken 2012 -> 0x01200001
#    Quicken 2013 -> 0x01300001
#    Quicken 2014 -> 0x01400001
#    Quicken 2015 -> 0x01500001
#    Quicken 2016 -> 0x01600001
#    Quicken 2017 -> 0x01600001                 (same code as 2016)
#    Quicken Classic (subscription, 2018+) -> 0x01600001   (unchanged since 2016)
#
#  Note: the code stopped changing after 2016. 2016, 2017, and every Quicken Classic
#  subscription release share 0x01600001, so they are NOT distinguishable by this value. Pick
#  the OLDEST version you actually want to open the file in; any Quicken whose gate constant is
#  >= the stamped value will open it.
# =====================================================================================
VERSION_CODES = {
    "2010": 0x01000001,
    "2011": 0x01100001,
    "2012": 0x01200001,
    "2013": 0x01300001,
    "2014": 0x01400001,
    "2015": 0x01500001,
    "2016": 0x01600001,
    "2017": 0x01600001,
    "classic": 0x01600001,     # Quicken Classic (subscription, 2018+); same code as 2016/2017
}


# =====================================================================================
#  Decryption / re-encryption  (standalone; no Quicken / no DLL needed)
# =====================================================================================
_DEFAULT_PRIMITIVE = bytes.fromhex("9bb8a0dade82e25eac5ffb148eab7f4c9fbd4c30")   # no-password files


def _password_primitive(password):
    h = bytearray(hashlib.sha1(password.encode("latin1")).digest())
    h[0:10] = b"\x00" * 10
    h = bytes(h)
    for _ in range(1272):
        h = hashlib.sha1(h).digest()
    return h


def _data_key(blob40, primitive):
    x = primitive[8:20] + primitive[0:8]
    for _ in range(1000):
        x = hashlib.md5(x).digest()
    pk = ARC2.new(x[:8], ARC2.MODE_CBC, x[8:16], effective_keylen=80).decrypt(blob40)
    if pk[32:] != bytes([8]) * 8:
        return None            # wrong password / not this scheme
    return pk[:32]


def _mixed_key(pk, material):
    mk = bytearray(pk)
    for i in range(32):
        mk[i] ^= i
    for j in range(8):
        mk[j]      ^= material[j]
        mk[j + 8]  ^= (material[j] + 1) & 0xFF
        mk[j + 16] ^= (material[j] + 2) & 0xFF
        mk[j + 24] ^= (material[j] + 3) & 0xFF
    return bytes(mk)


def _descramble(page):
    p = bytearray(page)
    for o in (14, 12, 10, 8, 6, 4, 2, 0):
        j = struct.unpack_from("<I", p, o)[0] % 0xFDF
        p[0x30 + j] ^= p[0x31 + j]
    return bytes(p)


def _scramble(page):
    # inverse of _descramble: apply the XOR pairs in ascending order (the writer's order)
    p = bytearray(page)
    for o in (0, 2, 4, 6, 8, 10, 12, 14):
        j = struct.unpack_from("<I", p, o)[0] % 0xFDF
        p[0x30 + j] ^= p[0x31 + j]
    return bytes(p)


def _is_ole(path):
    with open(path, "rb") as f:
        return f.read(8) == bytes.fromhex("d0cf11e0a1b11ae1")


def _read_stream(path):
    """Return the raw .QDF page stream (bare file or the .QDF stream of an OLE/CFB container)."""
    d = open(path, "rb").read()
    if d[:4] == bytes.fromhex("ac9ebd8f"):
        return d
    try:
        import olefile
    except ImportError:
        raise SystemExit("Missing required package 'olefile'.  Install:  pip install olefile")
    return olefile.OleFileIO(path).openstream(".QDF").read()


def decrypt_stream(stream, password=None):
    """Decrypt a raw .QDF page stream. Returns (plaintext_bytes, data_key) or (None, None)."""
    if stream[:4] != bytes.fromhex("ac9ebd8f") or stream[4:8] != bytes.fromhex("00000600"):
        raise SystemExit("This does not look like a Quicken v6 QDF file.")
    primitive = _password_primitive(password) if password else _DEFAULT_PRIMITIVE
    pk = _data_key(stream[0x108:0x108 + 40], primitive)
    if pk is None:
        return None, None
    out = bytearray()
    for n in range(len(stream) // PS):
        page = stream[n * PS:(n + 1) * PS]
        if n == 0:
            material = page[0x260:0x280]
            body = AES.new(_mixed_key(pk, material), AES.MODE_CBC, material[:16]).decrypt(page[0x280:0x280 + 0xD90])
            out += page[:0x280] + body
        else:
            p = _descramble(page)
            material = p[0:0x20]
            body = AES.new(_mixed_key(pk, material), AES.MODE_CBC, material[:16]).decrypt(p[0x20:0x20 + 0xFF0])
            out += material + body
    return bytes(out), pk


def encrypt_stream(plain, pk, orig_stream):
    """Re-encrypt a decrypted page stream. The inverse of decrypt_stream; byte-exact.
    Page 0's cleartext header + wrapped key are taken from the original (unchanged)."""
    out = bytearray()
    for n in range(len(plain) // PS):
        page = plain[n * PS:(n + 1) * PS]
        if n == 0:
            material = page[0x260:0x280]
            ct = AES.new(_mixed_key(pk, material), AES.MODE_CBC, material[:16]).encrypt(page[0x280:0x280 + 0xD90])
            out += orig_stream[:0x280] + ct
        else:
            material = page[0:0x20]
            ct = AES.new(_mixed_key(pk, material), AES.MODE_CBC, material[:16]).encrypt(page[0x20:0x20 + 0xFF0])
            out += _scramble(material + ct)
    return bytes(out)


# =====================================================================================
#  Locate the version field
#
#  The product version is NOT stored at a hard address. It is reached by following pointers in
#  the decrypted paged store, starting from the page-0 file header:
#
#    1. Page 0 (the file header) stores the type-directory page number as a u32 at +0x2E8.
#    2. Type directory page: payload is count (u32) + capacity (u16) at +0x30, then 8-byte
#       (chain-length, head-page) entries from +0x36. Entry 2 is the blob directory; its
#       head-page number is the entry's second u32.
#    3. Blob directory page (kind 5): same count/capacity header, then 8-byte (pointer, length)
#       slots from +0x36. Slots are indexed by blob type; the version lives in blob type 0, so
#       its slot is slot 0. (Blob type 1 is a separate 'file header' blob; not the version.)
#    4. The slot pointer decodes like any record pointer: page = ptr & 0xFFFFF,
#       offset = 0x30 + (ptr >> 20). The version u32 is at that blob's offset +0x0C.
#
#  Each hop reads a stored pointer, so the version is found wherever it actually lives. The
#  fixed VERSION_OFFSET above is only a fallback if the walk cannot complete.
# =====================================================================================
_ROOT_DIR_PTR = 0x2E8   # page 0 offset holding the type-directory page number
_VERSION_BLOB_TYPE = 0   # the version lives in blob type 0 (slot 0 of the blob directory)
_ENTRIES_PER_PAGE = 0xFDA // 8   # 8-byte slots in a page's 0xFDA-byte payload (= 507)


def _page_kind(plain, n):
    return struct.unpack_from("<H", plain, n * PS + 0x24)[0]


def _slot(plain, page, i):
    """Read the i-th 8-byte (a, b) slot of a directory/index page (slots start at page +0x36)."""
    return struct.unpack_from("<II", plain, page * PS + 0x36 + i * 8)


def _version_offset(plain):
    """Return the decrypted byte offset of the version u32 by following the pointer chain from
    the page-0 header, or None if the structure is not as expected (caller falls back)."""
    npg = len(plain) // PS

    # 1. page 0 -> type-directory page number
    dirpg = struct.unpack_from("<I", plain, _ROOT_DIR_PTR)[0]
    if not (0 < dirpg < npg) or _page_kind(plain, dirpg) != 3:
        return None

    # 2. directory entry 2 -> blob-directory head page
    if struct.unpack_from("<I", plain, dirpg * PS + 0x30)[0] < 3:   # count of entries
        return None
    _chainlen, blobdir = _slot(plain, dirpg, 2)
    if not (0 < blobdir < npg) or _page_kind(plain, blobdir) != 5:
        return None

    # 3. blob directory: slot for blob type 0  (page = t // epp, slot = t % epp)
    rid = _VERSION_BLOB_TYPE
    slot_page = blobdir + rid // _ENTRIES_PER_PAGE
    slot_idx = rid % _ENTRIES_PER_PAGE
    if slot_page >= npg:
        return None
    ptr, _ln = _slot(plain, slot_page, slot_idx)
    if ptr == 0:
        return None

    # 4. decode the pointer -> page, offset; version is at +0x0C in that blob
    page = ptr & 0xFFFFF
    off = 0x30 + (ptr >> 20)
    voff = page * PS + off + 0x0C
    if page >= npg or voff + 4 > len(plain):
        return None
    return voff


def _resolve_version_offset(plain):
    """The structural offset if it can be found, else the fixed fallback."""
    return _version_offset(plain) or VERSION_OFFSET


# =====================================================================================
#  Downgrade
# =====================================================================================
def read_version(stream, password=None):
    """Return the current product-version u32 stored in the file, or None if decryption fails."""
    plain, _ = decrypt_stream(stream, password)
    if plain is None:
        return None
    return struct.unpack_from("<I", plain, _resolve_version_offset(plain))[0]


def downgrade(in_path, out_path, new_version_code, password=None):
    """Write out_path = in_path with the product-version stamp set to new_version_code.
    Only the version bytes change; every other byte of the (re-encrypted) data is preserved."""
    # The version field is a fixed 4-byte little-endian u32. Reject anything that would not fit
    # in those 4 bytes, so a too-large value can never spill into the following field.
    if not (0 <= new_version_code <= 0xFFFFFFFF):
        raise ValueError(f"version code {new_version_code:#x} does not fit in a 4-byte field")
    stream = _read_stream(in_path)
    plain, pk = decrypt_stream(stream, password)
    if plain is None:
        return None            # wrong password
    plain = bytearray(plain)
    voff = _resolve_version_offset(plain)
    old = struct.unpack_from("<I", plain, voff)[0]
    struct.pack_into("<I", plain, voff, new_version_code)   # writes exactly 4 bytes at the resolved offset
    new_stream = encrypt_stream(bytes(plain), pk, stream)

    if _is_ole(in_path):
        import shutil, olefile
        shutil.copyfile(in_path, out_path)
        ole = olefile.OleFileIO(out_path, write_mode=True)
        ole.write_stream(".QDF", new_stream)      # same length -> container structure unchanged
        ole.close()
    else:
        open(out_path, "wb").write(new_stream)
    return old


# =====================================================================================
#  Main  (drag-and-drop friendly)
# =====================================================================================
def _print_targets():
    print("Known target versions:")
    for name in sorted(VERSION_CODES, key=lambda k: (VERSION_CODES[k], k)):
        print(f"    {name:8} (code {VERSION_CODES[name]:#010x})")


def _parse_target(s):
    """Resolve a target argument to (code, label, filename_suffix).
    Accepts a known version name (e.g. '2013'), or a raw version code:
      - hex with a 0x prefix   ('0x01300001')   -- recommended, unambiguous
      - bare hex that contains a letter a-f ('1300001' works, '1a' works)
      - a plain decimal number ('19922945')
    A plain all-digit string is read as DECIMAL, so write codes as 0x.. to be safe.
    Returns None if it can't be parsed or won't fit in the 4-byte version field."""
    s = s.strip()
    if s in VERSION_CODES:
        return VERSION_CODES[s], s, f"q{s}"
    # raw code: hex (with 0x, or bare hex containing a-f) or decimal
    code = None
    try:
        if s.lower().startswith("0x"):
            code = int(s, 16)
        elif all(c in "0123456789abcdefABCDEF" for c in s) and any(c in "abcdefABCDEF" for c in s):
            code = int(s, 16)                 # bare hex that contains a-f
        else:
            code = int(s, 10)                 # plain decimal
    except ValueError:
        return None
    if not (0 <= code <= 0xFFFFFFFF):
        return None
    # if the raw code matches a known version, use that name; else label by the hex value
    for name, c in VERSION_CODES.items():
        if c == code:
            return code, name, f"q{name}"
    return code, f"{code:#010x}", f"v{code:08x}"


def main():
    if len(sys.argv) < 2:
        print("Quicken QDF downgrader\n")
        print("Usage:  python qdf_downgrade.py  \"path\\to\\Your Data.QDF\"  <version>")
        print("   e.g.  python qdf_downgrade.py  \"My Data.QDF\"  2013")
        print("   or:   python qdf_downgrade.py  \"My Data.QDF\"  0x01300001   (raw version code)\n")
        _print_targets()
        print("\nYou can also pass a raw version code directly (hex like 0x01300001, or decimal)")
        print("instead of a name -- for versions not in the table above.")
        print("\nOr drag a .QDF file onto this script and type the version when asked.")
        input("\nPress Enter to close...")
        return

    in_path = sys.argv[1]
    if not os.path.isfile(in_path):
        print(f"File not found: {in_path}")
        input("Press Enter to close...")
        return

    # Target version. On the command line this may be a known name OR a raw code (hex/decimal).
    # The interactive prompt (drag-and-drop) only accepts names from the table.
    if len(sys.argv) >= 3:
        parsed = _parse_target(sys.argv[2])
        if parsed is None:
            print(f"\nCould not understand version '{sys.argv[2]}'.")
            print("Use a known name, or a raw code like 0x01300001 (hex) or a decimal number.")
            _print_targets()
            input("\nPress Enter to close...")
            return
    else:
        _print_targets()
        name = input("\nTarget version (e.g. 2013): ").strip()
        if name not in VERSION_CODES:
            print(f"\nUnknown target version '{name}'.")
            _print_targets()
            print("\n(To set a raw version code, re-run from the command line with the code as the"
                  " second argument, e.g.:  python qdf_downgrade.py \"My Data.QDF\" 0x01300001)")
            input("\nPress Enter to close...")
            return
        parsed = _parse_target(name)
    code, target, suffix = parsed

    # read current version; prompt for password if needed
    password = None
    stream = _read_stream(in_path)
    cur = read_version(stream, None)
    if cur is None:
        import getpass
        print("This file appears to be password-protected.")
        for _ in range(3):
            password = getpass.getpass("Enter the Quicken data-file password: ")
            cur = read_version(stream, password)
            if cur is not None:
                break
            print("  Incorrect password, try again.")
        if cur is None:
            print("Could not decrypt the file.")
            input("Press Enter to close...")
            return

    if cur == code:
        print(f"\nThe file is already version {target} ({code:#010x}); nothing to do.")
        input("Press Enter to close...")
        return
    if cur < code:
        print(f"\nNote: the file's current version ({cur:#010x}) is OLDER than the target"
              f" {target} ({code:#010x}). This would RAISE the version, not lower it.")
        if input("Continue anyway? (y/N): ").strip().lower() != "y":
            return

    base, ext = os.path.splitext(in_path)
    out_path = f"{base}_{suffix}{ext}"
    old = downgrade(in_path, out_path, code, password)
    print(f"\nWrote: {out_path}")
    print(f"  version stamp: {old:#010x}  ->  {code:#010x}  (target {target})")
    print("  Only the version stamp was changed; no records were converted.")
    print("\n  IMPORTANT -- no guarantees; data loss is possible:")
    print("    1. Keep your ORIGINAL file as a backup (this tool did not change it).")
    print("    2. Open the NEW file above in the target Quicken version.")
    print("    3. Immediately run  File -> File Operations -> Validate and Repair,")
    print("       and review the results before doing anything else.")
    print("    Records stored in a newer format than the older Quicken understands may be")
    print("    lost or corrupted. If anything looks wrong, go back to your backup.")
    input("\nDone. Press Enter to close...")


if __name__ == "__main__":
    main()
