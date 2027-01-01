# Quicken QDF Downgrader

**Downgrade a Quicken for Windows `.QDF` data file so that an older version of Quicken will open
it** — rewriting both the stored version stamp and the records themselves to the older year's
on-disk format. Works on Windows, macOS, and Linux.

A Quicken data file records which Quicken version wrote it. When a newer Quicken opens an older
file it offers to convert it; when an older Quicken opens a newer file it refuses, reporting that
the file was created by a newer version. This tool rewrites that stored version value so an
older Quicken accepts the file — and, by default, it also **converts each record down to the
older year's on-disk layout** (the reverse of Quicken's own upgrade step), so the older Quicken
reads records it understands instead of newer-format records it may mangle.

It writes a **new** file and never changes your original.

Two modes:

- **Default (stamp + record conversion):** rewrites the version stamp AND downgrades record
  layouts to the target year. Each record is converted to the older year's on-disk layout, the
  reverse of Quicken's own upgrade, one year-step at a time.
- **`--stamp-only`:** rewrites ONLY the version stamp, leaving records in their newer format.
  Faster, but the older Quicken reads newer-format records as-is and may lose or corrupt them.

> This is an independent, unofficial tool. It is not affiliated with or endorsed by Quicken Inc.
> Quicken is a trademark of its owner.

If you find this utility useful, starring the repo helps other people find it.

---

## ⚠️ READ THIS FIRST — no guarantees, possible data loss

**There are NO guarantees of any kind. There is a possibility of data loss or file corruption.
Use this tool at your own risk.**

In the default mode the script rewrites the version stamp and converts records to the target
year's layout. The conversions it performs are the inverses of the upgrade transforms. Most of the
upgrade transforms added fields, so by design this tool discards data.

With **`--stamp-only`** nothing is converted: Quicken has upgrade logic (old file to newer
Quicken) but **no downgrade logic**, so an older Quicken just opens the file and reads the records
as they are. Any record stored in a newer format than the older Quicken expects can be lost or
corrupted. The larger the version gap, the greater the risk.

### Supported targets and limitations

The tool should downgrade any 2011–2017 file to an earlier version, down to 2010. See below for a
link to a free download of Quicken 2013.

**Targeting 2010 is refused by default.** Memorized transactions had a major refactor in 2011, and
converting them back is not implemented in this tool. If you are OK with losing memorized
transactions, or just don't have any, use `--force` to override.

For a year-by-year summary of what changed in the file format, see
[`format-timeline.md`](format-timeline.md).

Before using this tool:

1. If you still have the Quicken version that created the file, open it there first and run
   **File → File Operations → Validate and Repair** (or **Super Validate**: hold **Ctrl+Shift**
   while opening File → File Operations → Validate and Repair). Fixing problems in the source
   version first gives the downgraded file the best chance of opening cleanly.
2. **Make a backup of your original `.QDF` file first.** Keep it safe; do not overwrite it.
3. Run the tool (it writes a separate new file and leaves your original alone).
4. Open the **new** file in the target Quicken version.
5. **Immediately** run Quicken's **File → File Operations → Validate and Repair** on the opened
   file, before doing anything else, and review the results.

If Validate and Repair reports problems, or anything looks wrong, go back to your backup.

**Envelope requirement:** this only works on Quicken **v6-envelope** `.QDF` files — that is,
**Quicken 2010 and later**. Older-format files (pre-2010) are a different, unsupported format.

### Usage

```
python qdf_downgrade.py "My Data.QDF" 2013                # stamp + convert records to 2013
python qdf_downgrade.py "My Data.QDF" 2013 --stamp-only   # only rewrite the version stamp
python qdf_downgrade.py "My Data.QDF" 2010 --force        # 2010 target (memorized txns lost)
python qdf_downgrade.py "My Data.QDF" 0x01300001          # raw version code instead of a year
```

Options: `--stamp-only`, `--force`, `--password PW`, `-o/--output PATH`, `--no-prompt`. With no
arguments (or drag-and-drop on Windows) it prompts for the target version. For scripting, pass
`--no-prompt` together with an explicit version and (if the file is protected) `--password`; the
tool then never prompts and exits non-zero instead of asking.

---

## Just want your data as QIF, OFX, or CSV instead?

If you don't need to open the file in Quicken and only want your transactions out, there is a
separate tool that exports a `.QDF` to QIF / OFX / CSV without Quicken:
**https://github.com/barberd/quicken-qdf-export**

## A free-as-in-beer Quicken 2013

Quicken provides Quicken 2013 as a free download:
**https://www.quicken.com/support/how-and-when-use-intermediate-version-convert-older-versions-quicken**

---

## How to use

### 1. Install Python

If you don't already have Python 3, install it from the official site: **https://www.python.org/downloads/**

**Windows**
1. Go to https://www.python.org/downloads/ and click **Download Python** (3.x).
2. Run the installer. **On the first screen, check the box "Add python.exe to PATH"**, then click
   **Install Now**.
3. Finish the installer.

**macOS**
1. Go to https://www.python.org/downloads/ and download the macOS installer.
2. Open the downloaded `.pkg` and follow the prompts.

### 2. Download and extract this tool

1. Go to the **Releases** page: **https://github.com/barberd/quicken-qdf-downgrader/releases**
2. Under the latest release, download the **`Source code (zip)`**.
3. **Extract/unzip it** (Windows: right-click → Extract All; macOS: double-click). You'll get a
   folder containing `qdf_downgrade.py` (the whole tool) and a couple of install helper files.

### 3. Install the required packages

Open the extracted folder and run the installer for your system:

- **Windows:** double-click **`install-requirements.cmd`**
- **macOS / Linux:** run **`install-requirements.sh`** (in Terminal: `sh install-requirements.sh`)

This installs the two packages the tool needs (`pycryptodome` and `olefile`). You only do this once.

### 4. Run it

Give the tool your Quicken file and the version you want it to open in.

**Windows** (Command Prompt / PowerShell, from inside the extracted folder):
```
python qdf_downgrade.py "C:\path\to\My Quicken Data.QDF" 2013
```

**macOS / Linux** (Terminal, from inside the extracted folder):
```
python3 qdf_downgrade.py "/path/to/My Quicken Data.QDF" 2013
```

Or, on **Windows**, **drag your `.QDF` file and drop it onto `qdf_downgrade.py`**, then type the
target version when asked.

If the file is password-protected, you'll be asked for the password.

The new file is written next to your original with the target version added to its name (for
example `My Quicken Data_q2013.QDF`). **Keep your original file as a backup.**

Run the tool with no version to see the list of known target versions.

**Setting a raw version code (command line only):** instead of a named version you can pass the
raw 4-byte version code directly, for a version not in the table — as hex (recommended) or
decimal:
```
python qdf_downgrade.py "My Data.QDF" 0x01300001
```
The value must fit in 4 bytes; the tool rewrites only those 4 bytes and nothing else. This option
is command-line only (the drag-and-drop prompt accepts named versions only).

---

## Supported files

Quicken for Windows `.QDF` files in the current (v6) format, as used by Quicken 2010 through
Quicken 2017. Both password-protected and non-password files are supported.

The later subscription-only **Quicken 2018 and later (including Quicken Classic)** releases use the
same `.QDF` record layout as Quicken 2016/2017, so at the time of publication this tool also works
on those data files. Quicken is still actively updated, however, so a future version could change
the format and break this.

## Troubleshooting

- **"Missing required package 'pycryptodome' / 'olefile'"** — run the installer from step 3
  (`install-requirements.cmd` on Windows, `install-requirements.sh` on macOS/Linux).
- **"This does not look like a Quicken v6 QDF file"** — the file may be a much older Quicken
  format, or not a `.QDF` at all.
- **"Unknown target version"** — only the versions listed by the tool are known; see the staged
  version table in `qdf_downgrade.py`.
- **Wrong password** — you get three tries; the password is the one you set in Quicken under
  *File → Set Password for this data file*.

## License

GPLv3 — see the [LICENSE](LICENSE) file. You are free to use, modify, and share this tool; if you
distribute a modified version, it must also be under the GPL and include its source.
