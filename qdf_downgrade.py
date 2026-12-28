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
qdf_downgrade.py -- downgrade a Quicken QDF (v6) data file so an older Quicken will open it.

A Quicken data file records which Quicken version wrote it. When a newer Quicken opens an older
file it offers to convert it; when an older Quicken opens a newer file it refuses ("file was
created by a newer version"). This tool rewrites that stored version value so an older Quicken
will accept the file -- and, by default, also converts each record down to the older year's
on-disk layout so the older Quicken reads records it understands.

It writes a NEW file (it never changes your original).

Two modes:
  * default         rewrite the version stamp AND convert records to the target year's layout.
  * --stamp-only    rewrite ONLY the version stamp; leave records in their newer format.

NO GUARANTEES -- DATA LOSS IS POSSIBLE. Downgrading drops fields that newer Quicken versions added
(there is no way to keep them in the older format). With --stamp-only nothing is converted, so the
older Quicken reads newer-format records as-is and may lose or corrupt them. Back up your original
first, and after opening the new file in Quicken immediately run
File -> File Operations -> Validate and Repair.
Only v6-envelope .QDF files are supported (Quicken 2010 and later).

Usage:
    python qdf_downgrade.py "My Data.QDF" 2013                (stamp + convert records)
    python qdf_downgrade.py "My Data.QDF" 2013 --stamp-only   (version stamp only)
    python qdf_downgrade.py "My Data.QDF"                     (lists known target versions)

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
        if sys.stdin.isatty():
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
#  Minimal record store (read + shrink-in-place)
#
#  Enough of the paged datastore to enumerate records of a type and rewrite a record body
#  SHORTER in place. We never grow a record or add pages, so no slot/free-list/leaf-insert
#  surgery is needed: shrinking only rewrites bytes inside an existing slot and fixes the two
#  length fields that must stay in sync:
#     * slot header length  (u16 at slot_body_offset - 6)
#     * leaf entry length    (u32 at leaf_entry + 4)
#  Directory layout: dir chain at page-0 +0x2E8, leaf head for type t at dir index 4+2t.
# =====================================================================================
class RecordStore:
    def __init__(self, plain):
        self.d = bytearray(plain)

    @property
    def npg(self):
        return len(self.d) // PS

    def _u16(self, o):
        return struct.unpack_from("<H", self.d, o)[0]

    def _u32(self, o):
        return struct.unpack_from("<I", self.d, o)[0]

    def _pb(self, pg):
        return pg * PS

    def _decode_ptr(self, ptr):
        return (ptr & 0xFFFFF, 0x30 + (ptr >> 20))

    def _dir_chain(self):
        head = self._u32(0x2E8)
        chain = [head]
        nx = self._u32(self._pb(head) + 0x28)
        while nx:
            chain.append(nx)
            nx = self._u32(self._pb(nx) + 0x28)
        return chain

    def _dir_head(self, idx):
        c = self._dir_chain()
        pg = c[idx // 507]
        a = self._pb(pg) + 0x36 + 8 * (idx % 507)
        return self._u32(a + 4)   # (chain-class, head-page); head is the 2nd u32

    def leaf_idx(self, t):
        return 4 + 2 * t

    def leaf_items(self, t):
        """Yield (leaf_entry_addr, body_offset, length, rid) for every record of type t."""
        head = self._dir_head(self.leaf_idx(t))
        pg = head
        while pg and pg < self.npg:
            base = self._pb(pg)
            cnt = self._u16(base + 0x34)
            w = self._u32(base + 0x30)
            for i in range(cnt):
                a = base + 0x36 + i * w
                ptr = self._u32(a)
                ln = self._u32(a + 4)
                rid = self._u32(a + 8)
                spg, soff = self._decode_ptr(ptr)
                yield (a, self._pb(spg) + soff + 8, ln, rid)
            pg = self._u32(base + 0x28)

    def read_body(self, body_off, length):
        return bytes(self.d[body_off:body_off + length])

    def shrink_body(self, leaf_entry_addr, body_off, old_len, new_body):
        """Rewrite a record body to new_body, which MUST be <= old_len. Updates the slot-header
        length (body_off-6) and the leaf-entry length (leaf_entry_addr+4). Leftover slot bytes
        are left as slack (still inside the slot's allocation)."""
        nl = len(new_body)
        if nl > old_len:
            raise ValueError("shrink_body refuses to grow a record")
        self.d[body_off:body_off + nl] = new_body
        struct.pack_into("<H", self.d, body_off - 6, nl)        # slot header length
        struct.pack_into("<I", self.d, leaf_entry_addr + 4, nl)  # leaf entry length

    def invalidate_idx_digest(self):
        """Zero the indexed-type marker of every 0x0fa digest so Quicken rebuilds the .IDX."""
        for a, bo, ln, rid in list(self.leaf_items(0x0fa)):
            if ln >= 8:
                struct.pack_into("<I", self.d, bo + 4, 0)




# ============================================================================================
#  Record-level downgrade transforms
# ============================================================================================

# ----------------------------------------------------------------------------------------------
# Version code per year (must match VERSION_CODES above). Ordered oldest -> newest.
# ----------------------------------------------------------------------------------------------
YEAR_CODE = {
    2010: 0x01000001,
    2011: 0x01100001,
    2012: 0x01200001,
    2013: 0x01300001,
    2014: 0x01400001,
    2015: 0x01500001,
    2016: 0x01600001,
    2017: 0x01600001,   # same code as 2016
}
# Years that have a DISTINCT on-disk record layout. 2016 and 2017 share a code AND layout, so a
# 2017->2016 "downgrade" is only a stamp change (handled by the stamp step, no record work).
LAYOUT_YEARS = [2011, 2012, 2013, 2014, 2015, 2016]   # 2010 handled specially; 2017==2016 layout

# ----------------------------------------------------------------------------------------------
# Record sizes per year (bytes). Only the types that CHANGE size within the supported range are
# listed; anything not here kept its size and needs no transform.
# ----------------------------------------------------------------------------------------------
SIZE = {
    # type : { year : size }
    0x0a3: {2012: 250, 2013: 270, 2014: 274, 2015: 274, 2016: 274},  # Account
    0x0a7: {2012: 150, 2013: 158, 2014: 158, 2015: 158, 2016: 266},  # FI online / BID
    0x0ae: {2012: 179, 2013: 191, 2014: 191, 2015: 191, 2016: 191},  # FI id
    0x0ab: {2012:  28, 2013:  28, 2014:  28, 2015:  28, 2016:  28},   # account child (44 @2017 only; 2017==2016 code so N/A in-range)
    0x0f2: {2012: 358, 2013: 358, 2014: 358, 2015: 390, 2016: 390},  # Security
    0x0f7: {2012: 195, 2013: 195, 2014: 211, 2015: 211, 2016: 211},  # Register txn
    0x0f8: {2012: 344, 2013: 360, 2014: 360, 2015: 360, 2016: 360},  # Register companion
    0x0fc: {2012: 195, 2013: 195, 2014: 211, 2015: 211, 2016: 211},  # Scheduled txn row
    0x105: {2012: 256, 2013: 256, 2014: 256, 2015: 256, 2016: 278},  # Scheduled body
    0x106: {2012: 195, 2013: 195, 2014: 211, 2015: 211, 2016: 211},  # Memorized txn
    0x134: {2012: 195, 2013: 195, 2014: 211, 2015: 211, 2016: 211},  # 0x13c account index
    0x135: {2012: 344, 2013: 360, 2014: 360, 2015: 360, 2016: 360},  # 0x134 sidecar
    0x086: {2012: 944, 2013: 961, 2014: 961, 2015: 961, 2016: 961},  # FITID -> ref
    0x08e: {2012: 944, 2013: 961, 2014: 961, 2015: 961, 2016: 961},  # downloaded payee
    0x13c: {2012: 944, 2013: 961, 2014: 961, 2015: 961, 2016: 961},  # canonical dl txn
    0x0b7: {2012: 195, 2013: 195, 2014: 211, 2015: 211, 2016: 211},  # user side of downloaded payee
    0x0b8: {2012: 344, 2013: 360, 2014: 360, 2015: 360, 2016: 360},  # 0x0b7 payee child
    0x0c2: {2012: 2058, 2013: 2058, 2014: 2058, 2015: 2058, 2016: 2059},  # sched-txn sidecar (+1 @2016)
    0x0fd: {2012: 344, 2013: 360, 2014: 360, 2015: 360, 2016: 360},  # schedule companion
    0x107: {2012: 344, 2013: 360, 2014: 360, 2015: 360, 2016: 360},  # memorized companion body
    # Shadow / archive copies of the account family (0x0d0->0x0a3, 0x0d4->0x0a7, 0x0db->0x0ae):
    0x0d0: {2012: 250, 2013: 270, 2014: 274, 2015: 274, 2016: 274},  # shadow of 0x0a3
    0x0d4: {2012: 150, 2013: 158, 2014: 158, 2015: 158, 2016: 266},  # shadow of 0x0a7
    0x0db: {2012: 179, 2013: 191, 2014: 191, 2015: 191, 2016: 191},  # shadow of 0x0ae
    0x099: {2012:  34, 2013:  36, 2014:  36, 2015:  36, 2016:  36},   # (unknown)
    0x0c6: {2012: 1921, 2013: 2561, 2014: 2561, 2015: 2561, 2016: 2561},  # Paycheck
    0x0ee: {2012: 1838, 2013: 2478, 2014: 2478, 2015: 2478, 2016: 2478},  # Paycheck child
    0x0cb: {2012: 1936, 2013: 2556, 2014: 2560, 2015: 2560, 2016: 2560},  # Loan details
    0x039: {2012: 2214, 2013: 2854, 2014: 2854, 2015: 2854, 2016: 2854},  # (unknown large)
    0x080: {2011: 846, 2012: 850, 2013: 850, 2014: 850, 2015: 850, 2016: 850},  # name catalog (insert @2012)
}

# Variable-length record types (NOT fixed-width). These must NEVER be truncated to a fixed size.
# 0x0b3 (split lines) and its scheduled/memorized twins (0x100, 0x10a) carry a variable number of
# lines. Their base/record width did not change in range, so no transform is needed -- but they are
# listed here so the tool can assert it never size-transforms them.
VARIABLE_LENGTH = {0x0b3, 0x100, 0x10a, 0x113, 0x110, 0x14b}

# Human-readable labels for progress messages.
LABEL = {
    0x0a3: "Account", 0x0a7: "FI online/BID", 0x0ae: "FI id", 0x0ab: "account child",
    0x0f2: "Security", 0x0f7: "Register txn", 0x0f8: "Register companion",
    0x0fc: "Scheduled txn", 0x105: "Scheduled body", 0x106: "Memorized txn",
    0x134: "0x13c index", 0x135: "0x134 sidecar", 0x086: "FITID->ref",
    0x08e: "Downloaded payee", 0x13c: "Canonical dl txn", 0x0b8: "Payee child",
    0x0b7: "Downloaded payee (user)", 0x0c2: "Sched-txn sidecar", 0x0fd: "Schedule companion",
    0x107: "Memorized companion", 0x0d0: "Account (shadow)", 0x0d4: "FI/BID (shadow)",
    0x0db: "FI id (shadow)",
    0x099: "(unknown 0x099)", 0x0c6: "Paycheck", 0x0ee: "Paycheck child",
    0x0cb: "Loan details", 0x039: "(unknown 0x039)",
}


# ==============================================================================================
#  Transform primitives.  Each takes the record body (bytes) and returns the downgraded body.
#  The two building blocks are remove_tail and remove_insert; the widen/restride ops are the only
#  cases that need more than a cut.
# ==============================================================================================
class Unsupported(Exception):
    pass


def remove_tail(body, keep):
    """APPEND-AND-ZERO inverse: keep the first `keep` bytes, drop the appended tail.
    If the record is already <= keep, leave it."""
    return body if len(body) <= keep else body[:keep]


def remove_insert(body, offset, length):
    """INSERT inverse: drop `length` bytes at `offset`, pulling the tail back down."""
    return body if len(body) < offset + length else body[:offset] + body[offset + length:]


def narrow(body, offsets, keep):
    """WIDEN inverse: at each offset (ascending) a 32-bit field was widened from 16 bits; rewrite
    it as 16 bits, pulling the following bytes back 2 each time. Then trim to `keep`.
    Raises Unsupported if a value does not fit in 16 bits."""
    for i, off in enumerate(sorted(offsets)):
        o = off - 2 * i                      # each prior narrow shifted the tail back 2
        v = struct.unpack_from("<I", body, o)[0]
        if v > 0xFFFF:
            raise Unsupported(f"widened value at +{off:#x} exceeds 16 bits")
        body = body[:o] + struct.pack("<H", v) + body[o + 4:]
    return body[:keep] if keep else body


def restride(body, arr_off, count, new_stride, segments, keep):
    """ARRAY inverse: an embedded array at `arr_off` grew per-element to `new_stride` bytes, with a
    gap inserted inside each element. `segments` is the list of (offset, length) slices WITHIN a
    new element to keep (in old-element order); concatenated they form the old element. The tail
    after the array is carried along; result is trimmed to `keep` (0 = no trim).
    count<0 means read a u16 element count at offset -count-1."""
    if count < 0:
        count = struct.unpack_from("<H", body, -count - 1)[0]
    out = bytearray(body[:arr_off])
    consumed = arr_off
    for i in range(count):
        es = arr_off + i * new_stride
        if es + new_stride > len(body):
            break
        for off, ln in segments:
            out += body[es + off:es + off + ln]
        consumed = es + new_stride
    if consumed < len(body):
        out += body[consumed:]
    return bytes(out[:keep] if keep else out)


# Dispatcher: apply an (op, *args) spec to a body.
def apply_op(body, spec):
    op = spec[0]
    if op == "tail":    return remove_tail(body, spec[1])
    if op == "insert":  return remove_insert(body, spec[1], spec[2])
    if op == "narrow":  return narrow(body, spec[1], spec[2])
    if op == "restride":return restride(body, spec[1], spec[2], spec[3], spec[4], spec[5])
    raise Unsupported(f"unknown op {op!r}")


# ==============================================================================================
#  Boundary table (DATA): {(from, to): {type: (op, *args)}}.
#  Types not listed here but whose SIZE shrinks across a boundary get an automatic ("tail", size).
#  Only non-tail (or non-size-derivable) ops need an explicit entry.
# ==============================================================================================
BOUNDARY_OPS = {
    (2013, 2012): {
        0x0cb: ("narrow", (0x79, 0x7d), 1936),      # two u32 fields (new offsets) narrowed to u16
        0x125: ("narrow", (0x04,), 0),              # one u32 field at +0x04 narrowed to u16
        0x0c6: ("restride", 0x61, -0x5c, 0x4d, ((0, 0x25), (0x39, 0x14)), 1921),  # count=u16@+0x5b
        0x0ee: ("restride", 0x0a, 32, 0x4d, ((0, 0x25), (0x39, 0x14)), 1838),
    },
    (2012, 2011): {
        0x080: ("insert", 0x2c0, 4),                # 4-byte field inserted at +0x2c0 (850 -> 846)
    },
}


def boundary_transforms(from_year, to_year):
    """Return {record_type: (op, *args)} for the single step from_year -> to_year (from>to)."""
    tf = {}
    # Automatic tail-trim for every type whose fixed size shrinks across this boundary.
    for t, bytab in SIZE.items():
        if t in VARIABLE_LENGTH:
            continue
        if from_year in bytab and to_year in bytab and bytab[from_year] > bytab[to_year]:
            tf[t] = ("tail", bytab[to_year])
    # Explicit ops override the automatic tail-trim.
    tf.update(BOUNDARY_OPS.get((from_year, to_year), {}))
    return tf


def steps(from_year, to_year):
    """The ordered list of single-step boundaries to go from from_year down to to_year."""
    ys = [y for y in LAYOUT_YEARS if to_year <= y <= from_year]
    ys = sorted(set(ys + [from_year, to_year]), reverse=True)
    ys = [y for y in ys if 2011 <= y <= 2016 or y in (from_year, to_year)]
    out = []
    prev = from_year
    for y in sorted([x for x in ys if x < from_year], reverse=True):
        out.append((prev, y))
        prev = y
    return out

def downgrade_records(plain, from_year, to_year, force=False, verbose=True):
    """Apply the per-record downgrade transforms to go from from_year down to to_year.
    Returns (new_plain_bytes, stats_dict). Raises SystemExit on an unsupported request."""
    if to_year < 2011 and not force:
        raise SystemExit(
            f"Refusing to target {to_year}: memorized transactions cannot be preserved below 2011.\n"
            "  Before 2011 a memorized transaction was a single 0x0f1 record; from 2011 on it is the\n"
            "  0x106/0x107/0x10f triplet. Collapsing the triplet back into 0x0f1 is not implemented,\n"
            "  so targeting 2010 WILL lose all memorized transactions.\n"
            "  Re-run with --force to proceed anyway (memorized transactions lost).")
    st = RecordStore(plain)
    stats = {}
    for (fy, ty) in steps(from_year, to_year):
        tf = boundary_transforms(fy, ty)
        if verbose:
            print(f"  step {fy} -> {ty}: {len(tf)} record type(s) to transform")
        for t, spec in sorted(tf.items()):
            n_ok = n_skip = 0
            for a, bo, ln, rid in list(st.leaf_items(t)):
                body = st.read_body(bo, ln)
                try:
                    nb = apply_op(body, spec)
                except Unsupported as e:
                    if not force:
                        raise SystemExit(
                            f"Record type 0x{t:03x} ({LABEL.get(t,'?')}) rid {rid}: {e}\n"
                            f"Re-run with --force to skip records that cannot be transformed "
                            f"(they will be left in the newer layout and may be rejected).")
                    n_skip += 1
                    continue
                if nb != body:
                    st.shrink_body(a, bo, ln, nb)
                    n_ok += 1
            if verbose and (n_ok or n_skip):
                lbl = LABEL.get(t, "?")
                msg = f"    0x{t:03x} {lbl}: {n_ok} rewritten"
                if n_skip:
                    msg += f", {n_skip} skipped (unsupported)"
                print(msg)
            stats[(fy, ty, t)] = (n_ok, n_skip)
    st.invalidate_idx_digest()
    return bytes(st.d), stats


# =====================================================================================
#  Downgrade
# =====================================================================================
def read_version(stream, password=None):
    """Return the current product-version u32 stored in the file, or None if decryption fails."""
    plain, _ = decrypt_stream(stream, password)
    if plain is None:
        return None
    return struct.unpack_from("<I", plain, _resolve_version_offset(plain))[0]


def _year_from_code(code):
    """Best-effort map a stored version code to a calendar year (for choosing transforms).
    Returns None if the code isn't a recognized year gate."""
    # 0x01600001 is ambiguous (2016/2017/Classic); treat as 2016 layout (newest distinct layout).
    for y in (2016, 2015, 2014, 2013, 2012, 2011, 2010):
        if YEAR_CODE[y] == code:
            return y
    return None


def downgrade(in_path, out_path, new_version_code, password=None,
              stamp_only=True, from_year=None, to_year=None, force=False, verbose=True):
    """Write out_path = in_path downgraded to new_version_code.

    stamp_only=True  (default, == legacy behaviour): rewrite ONLY the stored version stamp; no
                     records are converted.
    stamp_only=False: ALSO apply the per-record downgrade transforms from from_year down to
                     to_year before restamping. from_year/to_year default to the years implied by
                     the file's current stamp and new_version_code.
    """
    if not (0 <= new_version_code <= 0xFFFFFFFF):
        raise ValueError(f"version code {new_version_code:#x} does not fit in a 4-byte field")
    stream = _read_stream(in_path)
    plain, pk = decrypt_stream(stream, password)
    if plain is None:
        return None            # wrong password
    plain = bytearray(plain)

    cur_code = struct.unpack_from("<I", plain, _resolve_version_offset(plain))[0]

    if not stamp_only:
        fy = from_year or _year_from_code(cur_code)
        ty = to_year or _year_from_code(new_version_code)
        if fy is None or ty is None:
            raise SystemExit(
                f"Cannot map version codes to years for record transforms "
                f"(current={cur_code:#010x}, target={new_version_code:#010x}). "
                f"Use --stamp-only, or pass a recognized year target.")
        if ty < fy:
            if verbose:
                print(f"Transforming records {fy} -> {ty} ...")
            plain, _stats = downgrade_records(bytes(plain), fy, ty, force=force, verbose=verbose)
            plain = bytearray(plain)
        elif verbose:
            print(f"No record transforms needed ({fy} -> {ty}).")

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


def _build_argparser():
    import argparse
    ap = argparse.ArgumentParser(
        prog="qdf_downgrade.py",
        description="Downgrade a Quicken QDF data file so an older Quicken will open it. "
                    "By default this rewrites the version stamp AND converts records down to the "
                    "target year's layout (reverse of Quicken's upgrade). Use --stamp-only for the "
                    "old behaviour (version stamp only, no record conversion).")
    ap.add_argument("file", nargs="?", help="path to the .QDF file")
    ap.add_argument("version", nargs="?", help="target version: a year (2013) or raw code (0x01300001)")
    ap.add_argument("--stamp-only", action="store_true",
                    help="only rewrite the stored version stamp; DO NOT convert records "
                         "(legacy behaviour -- older Quicken reads newer records as-is, may lose data)")
    ap.add_argument("--force", action="store_true",
                    help="proceed through unsupported/lossy transforms (e.g. 2010 target drops "
                         "memorized transactions; records that cannot be converted are left as-is)")
    ap.add_argument("--password", default=None, help="data-file password (prompted if omitted)")
    ap.add_argument("-o", "--output", default=None, help="output path (default: <name>_<target>.QDF)")
    ap.add_argument("--no-prompt", action="store_true",
                    help="never prompt interactively (for scripting): fail instead of asking for a "
                         "missing version/password or a confirmation. Implies non-interactive -- "
                         "pass --password and an explicit version, and --force to accept warnings.")
    return ap


def main():
    """Parse args, run, and -- when launched interactively (e.g. drag-and-drop on Windows, which
    opens a window that would otherwise close instantly) -- pause once at the end so the user can
    read the output. --no-prompt and non-interactive (piped) invocations never pause."""
    ap = _build_argparser()
    args = ap.parse_args()
    code = 0
    try:
        _main(ap, args)
    except SystemExit as e:
        code = e.code if isinstance(e.code, int) else (0 if e.code is None else 1)
    # Pause only for an interactive session (a real tty) that did not opt out via --no-prompt.
    if not args.no_prompt and sys.stdin.isatty() and sys.stdout.isatty():
        try:
            input("\nPress Enter to close...")
        except EOFError:
            pass
    sys.exit(code)


def _main(ap, args):
    def _die(msg):
        print(msg)
        sys.exit(2)

    # No file at all -> usage + drag-and-drop help.
    if not args.file:
        if args.no_prompt:
            _die("error: no file given (--no-prompt set).")
        ap.print_help()
        print()
        _print_targets()
        return

    in_path = args.file
    if not os.path.isfile(in_path):
        print(f"File not found: {in_path}")
        sys.exit(2)

    # Resolve target: CLI arg (name or raw code), else interactive prompt (names only).
    if args.version:
        parsed = _parse_target(args.version)
        if parsed is None:
            print(f"\nCould not understand version '{args.version}'.")
            print("Use a known name, or a raw code like 0x01300001 (hex) or a decimal number.")
            _print_targets()
            sys.exit(2)
    else:
        if args.no_prompt:
            _die("error: no target version given (--no-prompt set). Pass a year or raw code.")
        _print_targets()
        name = input("\nTarget version (e.g. 2013): ").strip()
        parsed = _parse_target(name)
        if parsed is None or name not in VERSION_CODES:
            print(f"\nUnknown target version '{name}'.")
            _print_targets()
            return
    code, target, suffix = parsed

    # Read current version; prompt for password if needed.
    password = args.password
    stream = _read_stream(in_path)
    cur = read_version(stream, password)
    if cur is None:
        if args.no_prompt:
            _die("error: file is password-protected and no (or wrong) --password given (--no-prompt set).")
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
            sys.exit(2)

    if cur == code and args.stamp_only:
        print(f"\nThe file is already version {target} ({code:#010x}); nothing to do.")
        return
    if cur < code:
        print(f"\nNote: the file's current version ({cur:#010x}) is OLDER than the target"
              f" {target} ({code:#010x}). This would RAISE the version, not lower it.")
        if args.no_prompt:
            _die("error: refusing to raise the version without confirmation (--no-prompt set). "
                 "Re-run without --no-prompt to confirm, or choose a lower target.")
        if input("Continue anyway? (y/N): ").strip().lower() != "y":
            return

    base, ext = os.path.splitext(in_path)
    out_path = args.output or f"{base}_{suffix}{ext}"

    mode = "stamp only (no record conversion)" if args.stamp_only else "stamp + record conversion"
    print(f"\nDowngrading to {target} [{mode}] ...")
    old = downgrade(in_path, out_path, code, password,
                    stamp_only=args.stamp_only, force=args.force, verbose=True)
    if old is None:
        print("Could not decrypt the file (wrong password?).")
        return

    print(f"\nWrote: {out_path}")
    print(f"  version stamp: {old:#010x}  ->  {code:#010x}  (target {target})")
    if args.stamp_only:
        print("  Only the version stamp was changed; no records were converted.")
    else:
        print("  Records converted to the target year's layout; version stamp updated.")
    print("\n  IMPORTANT -- no guarantees; data loss is possible:")
    print("    1. Keep your ORIGINAL file as a backup (this tool did not change it).")
    print("    2. Open the NEW file above in the target Quicken version.")
    print("    3. Immediately run  File -> File Operations -> Validate and Repair,")
    print("       and review the results before doing anything else.")
    if args.stamp_only:
        print("    With --stamp-only, records are NOT converted: newer-format records may be")
        print("    lost or corrupted in the older Quicken. Drop --stamp-only to convert them.")


if __name__ == "__main__":
    main()
