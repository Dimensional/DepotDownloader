DepotDownloader
===============

Steam depot downloader utilizing the SteamKit2 library. Supports .NET 10

This program must be run from a console, it has no GUI.

## Installation

### Directly from GitHub

~~Download a binary from [the releases page](https://github.com/SteamRE/DepotDownloader/releases/latest).~~

### via Windows Package Manager CLI (aka winget)

~~On Windows, [winget](https://github.com/microsoft/winget-cli) users can download and install
the latest Terminal release by installing the `SteamRE.DepotDownloader`
package:~~

**NOT FOR THIS FORK**
```powershell
winget install --exact --id SteamRE.DepotDownloader
```

### via Homebrew

~~On macOS, [Homebrew](https://brew.sh) users can download and install the latest release by running the following commands:~~

**NOT FOR THIS FORK**
```shell
brew tap steamre/tools
brew install depotdownloader
```

## Usage Overview

DepotDownloader uses a command-based interface. The general syntax is:

```
depotdownloader <COMMAND> [OPTIONS...]
```

### Available Commands

- **`download`** - Download Steam content (apps, depots, workshop items)
- **`list-depots`** - List branches per depot from a CSV (no download required)
- **`validate-depot`** - Validate all chunks in a depot directory (offline)
- **`validate-chunk`** - Validate a single chunk file (offline)
- **`validate-chunkstore`** - Validate all chunks in a chunkstore (offline)
- **`validate-chunkstore-chunks`** - Validate specific chunks in a chunkstore (offline)
- **`reconstruct`** - Rebuild installed files offline from a manifest + archived chunks
- **`chunkstore`** - Pack/unpack/verify/stats/update/rebuild for chunk storage

For help on a specific command:
```
depotdownloader help <command>
```

For example:
```
depotdownloader help download
depotdownloader help validation
```

---

## Download Command

The `download` command is the primary way to download Steam content.

### Basic Syntax

```
depotdownloader download [OPTIONS...]
```

### Download Modes

DepotDownloader supports three mutually exclusive download modes:

#### 1. App-based Downloading
Download specific apps and depots from Steam.

```bash
depotdownloader download -app <id> [-depot <id>] [-manifest <id>] [OPTIONS...]
```

**Examples:**
```bash
# Download the latest version of an app
depotdownloader download -app 730

# Download a specific depot
depotdownloader download -app 730 -depot 731

# Download a specific manifest version
depotdownloader download -app 730 -depot 731 -manifest 7617088375292372759
```

#### 2. Manifest CSV Downloading
Download from a CSV file containing manifest data. This is useful for archiving multiple manifests.

**CSV Format:** `AppID,DepotID,ManifestID,Branch,Release Date`

```bash
depotdownloader download -manifest-csv <file> [OPTIONS...]
```

**Examples:**
```bash
# Download latest manifest per depot from CSV
depotdownloader download -manifest-csv manifests.csv

# Download ALL manifests from CSV (auto-enables raw mode)
depotdownloader download -manifest-csv manifests.csv -manifest-csv-all

# Download manifests for specific branch
depotdownloader download -manifest-csv manifests.csv -branch dev
```

#### 3. Workshop Downloading

Moved to the `workshop` command (`workshop download`), alongside automatic update tracking -
see [Workshop Update Tracking](#workshop-update-tracking) below. `download` no longer accepts any
workshop-related options at all; it prints a redirect to the new location. Note there's no bare
ID-list input under `workshop download` beyond a short ad-hoc `-workshop` list, either - a list
like that carries no tracking data, so anything larger should go through `workshop bootstrap` +
`-app` instead (see below).

```bash
depotdownloader workshop download -workshop 1885082371 770604181014286929
```

### Authentication Options

Parameter | Description
----------|------------
`-username <user>` | Steam account username for restricted content
`-password <pass>` | Steam account password (will be prompted if not provided)
`-remember-password` | Store login token for subsequent logins (use with `-username`)
`-qr` | Display QR code for Steam mobile app login
`-no-mobile` | Prefer entering 2FA code instead of mobile app prompt
`-loginid <#>` | Unique 32-bit Steam LogonID (required for multiple concurrent instances)

**Examples:**
```bash
# Login with username (password will be prompted)
depotdownloader download -app 730 -username myuser

# Login with password on command line
depotdownloader download -app 730 -username myuser -password mypass

# Remember password for future runs
depotdownloader download -app 730 -username myuser -remember-password

# Use QR code login
depotdownloader download -app 730 -qr
```

### Filtering & Selection Options

Parameter | Description
----------|------------
`-branch <name>` | Download from specified branch (default: `public`)
`-branchpassword <pass>` | Branch password if applicable
`-os <os>` | Operating system (`windows`, `macos`, `linux`)
`-osarch <arch>` | Architecture (`32`, `64`)
`-language <lang>` | Language (default: `english`)
`-all-platforms` | Download all platform-specific depots
`-all-archs` | Download all architecture-specific depots
`-all-languages` | Download all language-specific depots
`-lowviolence` | Download low violence depots
`-filelist <file>` | Text file containing list of files to download (prefix with `regex:` for regex patterns)

**Examples:**
```bash
# Download Linux version
depotdownloader download -app 730 -os linux

# Download specific branch
depotdownloader download -app 730 -branch beta -branchpassword secretpass

# Download specific files only
depotdownloader download -app 730 -filelist myfiles.txt

# Download all platforms
depotdownloader download -app 730 -all-platforms
```

### Output & Directory Options

Parameter | Description
----------|------------
`-dir <path>` | Output directory for downloaded files
`-manifest-only` | Download only human-readable manifests (no content)

**Examples:**
```bash
# Download to specific directory
depotdownloader download -app 730 -dir "C:\Games\CSGO"

# Download manifest only
depotdownloader download -app 730 -depot 731 -manifest-only
```

### Validation Options

Parameter | Description
----------|------------
`-validate` | Verify existing files against checksums (re-downloads if needed)
`-validate-chunks` | Validate chunks during download (slower but ensures integrity)

**Examples:**
```bash
# Validate existing files
depotdownloader download -app 730 -validate

# Validate chunks as they download
depotdownloader download -app 730 -validate-chunks
```

### Raw Archive Mode

Raw mode saves manifests and chunks in their original encrypted/compressed form for archival purposes.

Parameter | Description
----------|------------
`-raw` | Save raw manifests and chunks (no file installation)
`-raw-output <dir>` | Output directory for raw archives
`-raw-debug-json` | Write debug JSON for each manifest
`-raw-respect-filelist` | Only include files matching `-filelist`
`-raw-verify-chunks` | Verify chunk SHA1 hashes after download
`-raw-no-skip-existing` | Overwrite existing chunks
`-raw-dry-run` | Download manifests only, skip chunks

For a workshop item, `-raw-dry-run` now also applies to ancient/direct-URL UGC content, not just
chunk-based depot manifests (fixed - it previously had no effect there and always did a full
download regardless of the flag): the item's current metadata (title/filename/URL/reported size/
`time_updated`) is logged into its `ugc/<appid>/<id>/_meta.json` sidecar and `download_records.json`
with `"status": "logged"`, without fetching the actual file content.

**Note:** Raw mode is automatically enabled for CSV downloads and when downloading multiple manifests to prevent file overwrites.

**Examples:**
```bash
# Download in raw archive format
depotdownloader download -app 4000 -depot 4001 -raw

# Download with chunk verification
depotdownloader download -app 4000 -depot 4001 -raw -raw-verify-chunks

# Dry run (manifests only)
depotdownloader download -app 4000 -depot 4001 -raw-dry-run

# Download all manifests from CSV in raw mode
depotdownloader download -manifest-csv manifests.csv -manifest-csv-all
```

### Advanced Options

Parameter | Description
----------|------------
`-cellid <#>` | Override CDN CellID
`-max-downloads <#>` | Maximum concurrent chunk downloads (default: 8)
`-use-lancache` | Force downloads through Lancache (auto-detects Lancache server)
`-debug` | Enable verbose debug output
`-manifest-enc <hex>` | Encrypted manifest ID (requires `-branch` and depot key)

**Examples:**
```bash
# Increase concurrent downloads
depotdownloader download -app 730 -max-downloads 16

# Use Lancache
depotdownloader download -app 730 -use-lancache

# Enable debug logging
depotdownloader download -app 730 -debug
```

---

## List Depots Command

Display branches per depot from a CSV file without downloading.

### Syntax

```bash
depotdownloader list-depots <manifest.csv>
```

### Examples

```bash
# List all branches in a manifest CSV
depotdownloader list-depots manifests.csv
```

**Output:**
```
Branches by Depot (grouped by DepotID):

Depot 4001:
  - public
  - beta
- dev

Depot 4002:
  - public
```

---

## Validation Commands

DepotDownloader provides powerful offline validation tools for raw depot archives.

### Validation Overview

There are three types of validation:

1. **Download-time validation** (`-validate-chunks`) - Validates chunks as they download
2. **Post-download validation** (`-validate`) - Validates installed files against checksums
3. **Standalone validation** - Offline validation of raw archives (commands below)

### validate-depot

Validate all chunks in a depot directory, or only those that specific manifests reference.

```bash
depotdownloader validate-depot <depot-path> [manifest-file-or-dir...] [OPTIONS...]
```

Without a manifest, every chunk file in the folder is checked, but chunks that were never
downloaded can't be detected. With a manifest (`.manifest`, `.manif4` or `.manif5`), only the
chunks it references are checked, and any that aren't in the folder are listed as missing.

You can give several manifests, or a directory to use every manifest directly inside it. Chunks
shared between manifests are checked once, and any manifest with missing or invalid chunks is
listed at the end. If any manifest can't be read, nothing is validated.

Encrypted chunks need the depot's `.depotkey` file in the depot directory either way. The exit
code is non-zero if any chunk is missing or invalid, or if validation couldn't run.

**Options:**
- `-verbose`, `-v` - Show detailed output for each chunk
- `-threads <#>`, `-t <#>` - Number of threads (0 = auto-detect)

**Examples:**
```bash
# Validate depot with auto-detected threads
depotdownloader validate-depot depot/4001

# Check that every chunk one manifest needs is present and valid
depotdownloader validate-depot depot/4001 depot/4001/manifest/123456789.manif5

# Check every archived manifest at once
depotdownloader validate-depot depot/4001 depot/4001/manifest

# Validate with 16 threads and verbose output
depotdownloader validate-depot depot/4001 -verbose -threads 16
```

### validate-chunk

Validate a single chunk file.

```bash
depotdownloader validate-chunk <chunk-file> <depot-key-file> [uncompressed-length]
```

**Examples:**
```bash
# Validate a single chunk
depotdownloader validate-chunk chunk/abc123.bin depot/4001/4001.depotkey
```

### validate-chunkstore

Validate all chunks in a chunkstore.

```bash
depotdownloader validate-chunkstore <chunkstore-path> [OPTIONS...]
```

**Options:**
- `-depot <id>`, `-d <id>` - Depot ID (auto-detects if only one depot)
- `-key <file>`, `-k <file>` - Path to depot key file
- `-verbose`, `-v` - Show detailed output
- `-threads <#>`, `-t <#>` - Number of threads

**Examples:**
```bash
# Validate chunkstore
depotdownloader validate-chunkstore chunkstore/ -threads 16

# Validate with specific depot
depotdownloader validate-chunkstore chunkstore/ -depot 4001 -key depot/4001/4001.depotkey
```

### validate-chunkstore-chunks

Validate specific chunks in a chunkstore from a file list.

```bash
depotdownloader validate-chunkstore-chunks <chunkstore-path> <chunk-list-file> [OPTIONS...]
```

**Options:** Same as `validate-chunkstore`

**Examples:**
```bash
# Validate chunks from list
depotdownloader validate-chunkstore-chunks chunkstore/ chunks.txt -verbose
```

For comprehensive validation help:
```bash
depotdownloader help validation
```

---

## Chunkstore Command

Pack loose chunks (as produced by `download -raw`) into a chunkstore (a CSD/CSM pair) for
efficient, deduplicated storage of a depot's chunks, and manage that storage.

A single chunkstore always holds one encryption mode - either all chunks encrypted (as
downloaded from the CDN) or all already decrypted, never a mix; this is recorded in the
chunkstore's own metadata and enforced when packing.

### pack

Create or add to a chunkstore from loose chunk files.

```bash
depotdownloader chunkstore pack <input-chunks-folder> <output-chunkstore-folder> [OPTIONS...]
```

**Options:**
- `-depot <id>` - Depot ID (required for a new chunkstore)
- `-encrypted` / `-decrypted` - Mark chunks as encrypted/decrypted (default: auto-detect)
- `-max-file-size <bytes>` - Maximum size per CSD file (default: 2GB)
- `-threads <count>` - Parallel file reads (default: CPU count - 1)
- `-batch-size <count>` - Chunks to buffer in memory (default: 1000)
- `-checkpoint-interval <n>` - Save checkpoint every N chunks (default: 5000)

**Examples:**
```bash
depotdownloader chunkstore pack depot/4001/chunk/ chunkstore/ -depot 4001
depotdownloader chunkstore pack depot/4001/chunk/ chunkstore/ -depot 4001 -decrypted
```

### unpack

Extract chunks from a chunkstore back to individual loose files.

```bash
depotdownloader chunkstore unpack <chunkstore-folder> <output-chunks-folder> [OPTIONS...]
```

**Options:**
- `-depot <id>` - Depot ID (auto-detects if only one depot)
- `-threads <count>` - Parallel file operations (default: CPU count - 1)
- `-overwrite` - Overwrite existing files (default: skip existing)

**Examples:**
```bash
depotdownloader chunkstore unpack chunkstore/ extracted_chunks/
depotdownloader chunkstore unpack chunkstore/ extracted_chunks/ -depot 4001 -threads 16
```

### verify

Validate chunk integrity by reading each chunk from the CSD via the CSM's metadata,
decrypting (if the chunkstore is encrypted) and decompressing it, and checking the result
against its SHA1 name. This is also available under the `validate-chunkstore` /
`validate-chunkstore-chunks` command names, which are aliases for `chunkstore verify`.

```bash
depotdownloader chunkstore verify <chunkstore-folder> [OPTIONS...]
```

**Options:**
- `-depot, -d <id>` - Depot ID (auto-detects if only one depot)
- `-key, -k <path>` - Path to depot key file
- `-chunks <file>` - Only verify the SHA1s listed in this file (one per line, or first
  column of a CSV; `#` comments allowed)
- `-threads, -t <count>` - Parallel validation threads (default: auto)
- `-verbose, -v` - Show result for every chunk
- `-no-resume` - Ignore existing checkpoint, start fresh

**Examples:**
```bash
depotdownloader chunkstore verify chunkstore/
depotdownloader chunkstore verify chunkstore/ -depot 4001 -key depot.key
depotdownloader chunkstore verify chunkstore/ -chunks suspect_chunks.txt
```

### stats

Display chunk count, file sizes, and storage metrics for a chunkstore.

```bash
depotdownloader chunkstore stats <chunkstore-folder> [OPTIONS...]
```

**Options:**
- `-depot <id>` - Depot ID (auto-detects if only one depot)

**Examples:**
```bash
depotdownloader chunkstore stats chunkstore/
depotdownloader chunkstore stats chunkstore/ -depot 4001
```

### update

Cheaply appends chunks from a folder to an existing chunkstore - the way to bring a store up
to date after a game update. Only chunks not already present are added; existing CSD/CSM data
is never touched or re-sorted, so the storage cost is proportional to what's actually new, not
to the size of the store already on disk (a 400GB store gaining 5 new chunks costs ~5 chunks,
not another 400GB). The result is **not** alphanumerically sorted - see `rebuild` below.

```bash
depotdownloader chunkstore update <new-chunks-folder> <existing-chunkstore-folder> [OPTIONS...]
```

**Options:**
- `-depot <id>` - Depot ID (auto-detects if only one depot)
- `-max-file-size <bytes>` - Maximum size per CSD file (default: 2GiB, min: 1GiB)
- `-threads <count>` - Parallel file reads (default: CPU count - 1)
- `-batch-size <count>` - Chunks to buffer in memory (default: 1000)
- `-checkpoint-interval <n>` - Save checkpoint every N chunks (default: 5000)

Requires an existing chunkstore at the target (use `pack` to create one first); refuses if the
input folder contains chunks that don't match the store's own encryption mode.

**Examples:**
```bash
depotdownloader chunkstore update depot/4001/new_chunks/ chunkstore/ -depot 4001
```

### rebuild

Re-sorts every chunk in a chunkstore into a fresh, alphanumerically-ordered copy - the same
canonical, byte-for-byte-deterministic layout a from-scratch `pack` of the same chunk set would
produce. This is what restores that determinism after incremental `update` calls have appended
chunks out of order (relevant e.g. for checksumming a chunkstore the way No-Intro checksums a
canonical ROM file). Deliberately expensive: since sorted offsets can't be computed without a
full copy, it needs up to ~2x storage transiently. The original is never modified or deleted -
once you've confirmed the new store (e.g. with `verify`), replace the original yourself.

```bash
depotdownloader chunkstore rebuild <chunkstore-folder> <output-folder> [OPTIONS...]
```

**Options:**
- `-depot <id>` - Depot ID (auto-detects if only one depot)
- `-max-file-size <bytes>` - Maximum size per CSD file (default: 2GiB, min: 1GiB)
- `-threads <count>` - Parallel chunk reads (default: CPU count - 1)
- `-batch-size <count>` - Chunks to buffer in memory (default: 1000)
- `-checkpoint-interval <n>` - Save checkpoint every N chunks (default: 5000)
- `-no-resume` - Ignore an existing partial rebuild, start fresh
- `-delete-source-as-we-go` - Delete old segments from the source as soon as every chunk they
  hold is durably confirmed copied, instead of waiting until the whole rebuild finishes. Bounds
  storage overhead to roughly the still-pending portion of the source rather than the whole
  store - but this **permanently deletes parts of the source while the operation runs**, not
  just at the end. Safe to interrupt and resume (deletion only ever happens after a checkpoint
  confirming those chunks is durably saved, and a fresh post-write byte comparison runs before
  anything old is removed), but it's a fundamentally different risk profile than the default
  (which never touches the source at all) - opt in deliberately.

**Examples:**
```bash
depotdownloader chunkstore rebuild chunkstore/ chunkstore_rebuilt/ -depot 4001
depotdownloader chunkstore rebuild chunkstore/ chunkstore_rebuilt/ -depot 4001 -delete-source-as-we-go
```

For more details:
```bash
depotdownloader help chunkstore
```

---

## Reconstruct Command

Rebuilds installed depot files entirely offline from a saved manifest, a depot key, and
previously-archived chunk data (loose files from `download -raw`, or a packed chunkstore).
No Steam connection required.

Every in-scope file is always rewritten from scratch - reconstruct never trusts or reuses
partial output, so it's always safe to re-run after an interruption.

```bash
depotdownloader reconstruct <manifest-file> [OPTIONS...]
```

**Options:**
- `-manifest <file>` - Manifest file (alternative to the positional argument)
- `-output <dir>` - Output directory for reconstructed files (required unless `-list-files`)
- `-depot <id>` - Depot ID (for key lookup / chunk source auto-detect)
- `-depotkey <hex>` / `-depotkey-file <path>` - Depot key
- `-chunks <dir>` - Loose chunk folder (default: auto-detect `depot/<id>/chunk`)
- `-chunkstore <dir>` - Packed chunkstore folder (mutually exclusive with `-chunks`)
- `-filelist <file>` - Only reconstruct files matching this list (literal paths or
  `regex:<pattern>` lines, same format as `download -filelist`)
- `-files <list>` - Inline equivalent of `-filelist`: a `;`-separated list of literal paths
  and/or `regex:<pattern>` entries (`;` rather than `,` since a regex can itself contain
  commas, e.g. a `{2,4}` quantifier). Combines with `-filelist` if both are given.
- `-list-files` (alias `-list`) - List every file recorded in the manifest and exit - no
  reconstruction happens, so `-output`/`-chunks`/`-chunkstore` aren't needed. Plain output is
  one path per line, sorted, directly reusable as `-filelist` input; add `-verbose` for each
  file's type/size/chunk count.
- `-validate` - Verify each file's whole-content SHA1 against the manifest after writing
- `-threads <count>` - Max parallel file writers (default: CPU count - 1)
- `-fail-fast` - Stop enqueuing further files after the first failure
- `-verbose`, `-v` - Show per-file progress output (or extra columns with `-list-files`)

Without `-filelist`/`-files`, every file in the manifest is in scope - reconstructing the
whole depot versus a single file is just a matter of how narrow that filter is. A raw-saved
manifest (`.manif4`/`.manif5`) stores filenames AES-encrypted and base64-wrapped, not
human-readable, until decrypted with the depot key - required for `-list-files` just as much
as for actually reconstructing.

**Examples:**
```bash
# Loose chunks, auto-detecting the depot key and chunk folder
depotdownloader reconstruct depot/4001/manifest/123.manifest -output game/ -depot 4001

# From a chunkstore, with post-write validation
depotdownloader reconstruct depot/4001/manifest/123.manifest -output game/ -chunkstore chunkstore/ -validate

# Only specific files, from a saved list
depotdownloader reconstruct depot/4001/manifest/123.manifest -output game/ -depot 4001 -filelist important_files.txt

# See what's in a manifest before deciding what to reconstruct
depotdownloader reconstruct depot/4001/manifest/123.manif5 -depotkey-file depot/4001/4001.depotkey -list-files

# Just one file, without writing a filelist for it
depotdownloader reconstruct depot/4001/manifest/123.manifest -output game/ -depot 4001 -files "bin/game.exe"
```

For more details:
```bash
depotdownloader help reconstruct
```

---

## Workshop Update Tracking

**Experimental.** `bootstrap`, `poll`, and `refresh` have only been validated against a small number
of apps so far - behavior on an untested app's workshop may differ from what's documented below.

The single place all workshop acquisition and tracking happens - replaces the old workshop-related
`download` options (moved here as `workshop download`) and adds automatic update tracking across
**an entire app's workshop**, covering both storage kinds:
- **Chunk-based** items (depot ID == app ID, the modern format most current workshop content uses)
- **Ancient UGC** items (direct-URL content, some dating back to 2012) - handled automatically, no
  separate walk needed, but archived differently (see Download below)

Built on SteamKit2 unified-messages calls, not the public Steamworks Web API:

- **`PublishedFile.QueryFiles`** - the same backend the workshop browse page itself uses. Works
  anonymously. Used by `bootstrap` to walk an entire app's workshop once, and by `poll` (with its
  created/updated date filters) to list just what changed since.
- **`PublishedFile.GetItemChanges`** - a per-app delta feed: "everything changed since this
  timestamp." Only used by `poll -item-changes`. **Requires an authenticated login - anonymous
  returns `EResult.AccessDenied`.**
- **`PublishedFile.GetChangeHistory`** - one item's full changelog. Works anonymously. Used by
  `download -history`.

```bash
depotdownloader workshop bootstrap -app <appid> [OPTIONS...]
depotdownloader workshop download -app <appid> [OPTIONS...]
depotdownloader workshop download -workshop <id> [<id>...] [OPTIONS...]
depotdownloader workshop poll -app <appid> [OPTIONS...]
depotdownloader workshop refresh -app <appid> [OPTIONS...]
depotdownloader workshop status -app <appid> [-output <dir>] [-list [-kind chunk|ancient|unknown] [-only <id,id2,...>] [-name <pattern>] [-banned-only] [-deleted-only] [-inaccessible-only] [-show-history] [-limit N]]
```

### Storage

Each app's catalog is a SQLite database, `depot/<appid>/workshop_catalog.db`, in WAL (write-ahead
log) mode - safe for one writer plus any number of concurrent readers (e.g. running `status` while a
`bootstrap` is in progress). Open it directly with the `sqlite3` CLI, DB Browser for SQLite, or any
other standard SQLite tool for ad-hoc queries.

**Migrating a catalog from before this project used SQLite**: a standalone tool at
`tools/MigrateWorkshopCatalog/` converts an old `workshop_catalog.bin` into the new
`workshop_catalog.db`. It never modifies the source file and refuses to overwrite an existing
destination (delete it first to re-run).

```bash
dotnet run --project tools/MigrateWorkshopCatalog -c Release -- <path-to-old-workshop_catalog.bin> <appid> <output-root>
```

### Bootstrap

One-time per app, resumable. Pages through the entire workshop via `QueryFiles` and records every
item's current content handle, title, and update time into the catalog, classifying each item as
chunk-based or ancient UGC as it goes. **Catalog-only by default**: it records metadata and does not
download any manifest/chunk/UGC content - that's `download`'s job (`-manifests-only` is the opt-in
exception, for prefetching manifests during the same walk). Safe to interrupt and resume; it resumes
from its last saved page. Requests are paced and retried automatically to tolerate throttling on a
long run.

#### Ranking, completeness, and known gaps

Bootstrap walks `query_type` 1 (`RankedByPublicationDate`, sorted by creation time) by default -
`-query-type` can override this, but 21 (`RankedByLastUpdatedDate`) is not a safe choice for a
long-running walk of an actively-changing workshop, since an item updated mid-scan can move to a
position the walk has already passed and go unrecorded by that run.

Even under the safe ranking, a single bootstrap pass can still miss two kinds of item:
- A brand-new item published after the scan has already passed the "newest" end of the ranking.
- An existing item transiently absent from one page's results at the moment the cursor reaches it.

Both are recovered by running `poll` after bootstrap - its first run lists everything created or
updated since bootstrap started, so a previously-missed item surfaces there as an ordinary new entry.
This is why bootstrap-once-then-poll-regularly is the intended usage, not bootstrap alone.

**A third, different gap: items Steam gates behind `required_flags`** (e.g. `incompatible`) are
invisible to a plain `QueryFiles` request no matter how many times it's re-run, even though the item
resolves normally by direct ID lookup - re-running the main walk never finds these. `bootstrap`
therefore also runs a `required_flags: ["incompatible"]` pass every time the main walk is complete,
using its own independent cursor (`IncompatibleWalkCursor`). This pass always re-walks fully on every
`bootstrap` invocation rather than running once - an item's incompatible status can change over time
(e.g. after a game update), so a one-shot "done" flag would stop catching newly-flagged items.
`IncompatibleWalkCompleted` (shown in `workshop status`) only indicates it has run at least once.
`poll` runs the same `required_flags` pass for items created or updated inside its own window.

A `QueryFiles` result can occasionally carry no title, no manifest handle, and no update time at
once - not a normal item, and not independently resolvable via `GetDetails` either. Such results are
skipped (with a printed warning naming the ID) rather than recorded as a catalog entry. An
already-recorded one from before this fix isn't cleaned up automatically - delete it directly
(`DELETE FROM items WHERE PublishedFileId = <id>;`) if one turns up in an existing catalog.

**A catalog's `QueryType` is pinned on its first bootstrap run and cannot be changed in place** -
changing it requires deleting that app's catalog and re-bootstrapping from scratch (every
already-recorded item's history is lost either way, only the time to re-scan is the cost).

**Interleaving `bootstrap` and `poll` on the same catalog is safe**, including pausing a multi-day
bootstrap to run poll and resuming it afterward.

`-reset-cursor` is a recovery option, not needed for a normal resume: it resets `BootstrapCursor`
back to `"*"` but re-enters the walk bounded by the lowest `time_created` already reached, instead of
restarting from the newest item - every already-recorded item and its history is kept either way.

#### History tracking

Full history is fetched by default, not just each item's current state - both `bootstrap` and `poll`
call `GetChangeHistory` per item and store every version (oldest first). Pass **`-shallow`** to skip
this during a walk - items are recorded with just their current version and marked
history-incomplete, backfilled later instead of paid for up front. Worth using on a large workshop's
first bootstrap, since a per-item history fetch adds real time at scale.

Steam's changelog doesn't list every content update - some items' current version is missing from
it, sometimes for years. When that happens the current version is added to the recorded history (with
the item's last-updated time), so history always includes what's live now. Catalogs recorded before
this was handled get the affected items re-queued for backfill automatically the first time a newer
build opens them.

Incomplete items are backfilled two ways:
- **Organically**: any item `poll` reports as changed gets a full history re-fetch regardless of its
  current completeness.
- **Via a bounded sweep**: `-backfill-batch <n>` (default 200; 0 disables) runs at the start of every
  `bootstrap` or `poll` invocation, fetching full history for up to `n` items still marked
  incomplete. It's a per-run cap, not "keep going until none remain" - a large backlog is cleared
  across several invocations. Items marked deleted or inaccessible are skipped. When a history fetch
  fails, the item is checked with `GetDetails`, and if Steam reports it gone (`FileNotFound`) or
  hidden (`AccessDenied`) it's marked deleted or inaccessible, the same as `refresh` would. An item Steam answers with an empty changelog (common for older
  ancient-UGC items) counts as complete, with its current version as its only known one.

### Download

The actual content-acquisition step, in two forms:
- **Catalog-driven** (`-app <appid>`): walks an app's existing catalog and archives its items -
  narrow with `-only <id,id2,...>`, or cap with `-max-items <n>` for incremental processing.
- **Ad-hoc** (`-workshop <id>...`): specific IDs, resolved and downloaded directly - no prior
  `bootstrap` needed, and a mixed list can span different apps. Each resolved item is also upserted
  into its own app's catalog as a side effect. There's no bare-file/CSV variant of this - use the
  catalog-driven form for anything beyond a handful of IDs.

Chunk-based items land at `depot/<appid>/manifest/<workshopId>_<title>_<manifestId>`; ancient items
go through the UGC direct-download path with their own per-item sidecar
(`ugc/<appid>/<id>/_meta.json`), so re-checking an unchanged ancient item is cheap.

`-history` downloads every historical version via `GetChangeHistory`, plus the current version when
the changelog doesn't list it. For ancient UGC this is
best-effort: only the current version's file is actually fetchable, so an old version can be
discovered and logged but not necessarily re-downloaded.

### Poll

Cheap and repeatable - the same command serves both a manual checkup and a scheduled task/cron. Lists
every item created or updated since the last poll, then archives just the new and changed ones the
same way `download -app` would. Works anonymously, and there's no limit on how long you can go
between polls - a longer gap just means more to list.

How the window works:
- It uses `QueryFiles` with a created-since filter and an updated-since filter, each run once plain
  and once for `incompatible`-flagged items. Both filters are needed: an item that hasn't been
  updated since it was created never matches "updated since", and on a busy workshop that's most new
  items.
- Each poll starts 48 hours (`-overlap-hours`) before the previous poll's start, because an item can
  show up in listings hours after its own creation or update time. Re-listed items that are already
  current are skipped with no further requests.
- The window only moves forward after every listing finished. A poll that fails or is interrupted
  leaves it alone, so the next one asks for the same window again instead of leaving a gap.
- A catalog's first poll starts at its bootstrap, so it picks up everything since then. On a busy
  workshop that can be thousands of items - try `-dry-run` or `-catalog-only` first.
- `-since <date>` lists from an earlier point for one run, e.g. as an occasional deeper re-check.

Pass **`-catalog-only`** to update the catalog (and history) for every new/changed item without
archiving any content - the poll equivalent of bootstrap's own plain default.

Removals don't show up in a listing at all - a deleted, banned, or private item just stops appearing.
Use `refresh` for those.

Poll also processes every item flagged for it, however old the change: new content `refresh` found
(refresh records it but never fetches history or downloads), and any item whose archive step failed
on an earlier poll. Flagged items get the full treatment - history, and archive unless
`-catalog-only` - and the flag clears once they're through. `-catalog-only` clears it too, since
that's all the processing a catalog-only poll does.

**`-item-changes`** uses the old `GetItemChanges` feed instead of listing, for comparison. It needs an
authenticated login, it never reports a new item that hasn't been updated since it was created, and
it returns `EResult.Ignored` (exit code 2) for a starting point more than roughly 4-7 days old on a
busy app - and on at least one app even for a starting point seconds old. It keeps its own watermark,
separate from plain poll's.

### Refresh

Re-verifies already-known catalog entries directly against `PublishedFile.GetDetails`, batched. This
catches what `bootstrap`/`poll` can't: correcting a stale title/kind/manifest handle, and positively
detecting a removal - both simply stop appearing in listings otherwise, with no signal
distinguishing why. Catalog-only, like `bootstrap`'s plain default - never downloads content, so an
item it finds with new content is recorded and flagged for the next `poll` to fetch history for and
archive (`UPDATED` in its output). Works anonymously.

What it can find about an item that's gone from listings:
- **Deleted** - `GetDetails` answers `FileNotFound`. The item no longer exists.
- **Inaccessible** - `GetDetails` answers `AccessDenied`, anonymous and logged in alike. The item
  exists but won't resolve - most likely private to its author, or hidden by Steam.
- **Banned** / **not public** - the item still resolves, with `banned` or a nonzero `visibility`
  (0=Public, 1=FriendsOnly, 2=Private, 3=Unlisted) set.

Each is printed once, when an item first enters that state, and only counted after that - a refresh
over a large catalog no longer re-lists every known-deleted item on every run. An item that resolves
again is printed as `RESTORED`/`ACCESSIBLE` and the flag clears. The history backfill skips deleted
and inaccessible items, and marks them itself when an item's history fetch fails for that reason.

`-batch-size` (default 100) controls IDs per `GetDetails` request.

### Options

**bootstrap:**
- `-page-size <n>` - Items per `QueryFiles` page (default 100)
- `-max-items <n>` - Stop after at least this many items (testing - leaves bootstrap
  unmarked-complete so a later run continues normally)
- `-query-type <n>` - `EPublishedFileQueryType` (default 1 = `RankedByPublicationDate`; see
  "Ranking, completeness, and known gaps" above)
- `-manifests-only` (alias `-raw-dry-run`) - Also fetch each item's manifest (chunk-based) or log its
  metadata (ancient UGC) during this same walk. Much slower for a large workshop - pair with
  `-max-items`, or just use `download`/`poll` for what's actually changed.
- `-shallow` - Skip fetching full `GetChangeHistory` per item during this walk
- `-backfill-batch <n>` - Items to backfill full history for per run (default 200; 0 disables)
- `-reset-cursor` - Recovery only, not needed for a normal resume

**download:**
- `-history` - Every historical version, not just current
- `-only <id,id2,...>` - Catalog-driven mode only: restrict to specific IDs
- `-max-items <n>` - Catalog-driven mode only: stop after this many entries (resumable)
- `-manifests-only` (alias `-raw-dry-run`) - Manifest-only for chunk-based items, metadata-only for
  ancient UGC

**poll:**
- `-dry-run` - Report what would be checked/downloaded - lists, but fetches and changes nothing
  else; safe to run repeatedly before a real poll
- `-catalog-only` - Update the catalog for every new/changed item without archiving content
- `-manifests-only` - Same meaning as on `download` above
- `-shallow` - Same meaning as on `bootstrap` above - also skips this run's `-backfill-batch` sweep
- `-backfill-batch <n>` - Same meaning as on `bootstrap` above (runs after this poll's own items)
- `-since <date>` - List from this point for one run (`yyyy-mm-dd`, read as UTC, or a Unix
  timestamp) instead of the last poll's start minus the overlap
- `-overlap-hours <n>` - How far before the last poll's start to re-list (default 48)
- `-item-changes` - Use `GetItemChanges` instead of listing (see Poll above)

**refresh:**
- `-only <id,id2,...>` - Restrict to specific catalog IDs instead of the whole thing
- `-deleted-only` / `-inaccessible-only` - Re-check only items marked deleted / inaccessible (both
  together re-check both groups) - a quick way to catch any that came back, without refreshing the
  whole catalog. A full refresh re-checks them too.
- `-batch-size <n>` - IDs per `GetDetails` request (default 100)
- `-max-items <n>` - Stop after checking this many IDs (resumable)

**Common options:** `-output <dir>`, `-username`/`-remember-password` (everything here runs
anonymously except `poll -item-changes`; catalog-driven `download` inherits whatever the items
themselves require).

### Inspecting a catalog

`status` alone prints aggregate counts. `status -list` shows what was recorded: one row per item
(ID, kind, manifest/content handle, last-update/last-seen time, history count/completeness, title -
tagged `[DELETED]`, `[INACCESSIBLE]`, `[BANNED]`, or `[NOT PUBLIC]` if a `refresh` found any, and
`[WAITING FOR POLL]` if flagged for the next poll). Defaults to the first
200 matching rows (`-limit 0` for all); narrow with `-kind chunk|ancient|unknown`,
`-only <id,id2,...>`, `-name <pattern>` (a case-insensitive regex, so plain text works as a
substring search and `-name "Mario|Samus|Metroid"` matches any of several names),
`-banned-only`/`-deleted-only`/`-inaccessible-only` (only what `refresh` or backfill has actually
found), and/or `-show-history`
(prints each matching row's full recorded history underneath it).

Titles can legitimately contain control characters (e.g. a trailing newline) - every place a title
is printed shows these as visible escaped text instead of letting them break a table row, though
what's stored in the catalog stays byte-for-byte accurate to what Steam returned.

### Planned: standalone poll daemon

`poll` today is a single non-interactive pass with a clean exit code (0 success, 1 error, 2 =
`EResult.Ignored` under `-item-changes`), schedulable as-is via cron/Task Scheduler/systemd for any
one app. A dedicated
process for tracking many apps at once on their own schedule is planned but not built yet.

**Examples:**
```bash
depotdownloader workshop bootstrap -app 4000
depotdownloader workshop bootstrap -app 4000 -max-items 500 -manifests-only  # small test slice, with manifests
depotdownloader workshop download -app 4000                                 # current version of everything tracked
depotdownloader workshop download -app 4000 -history -only 2956730580       # full version history, one item
depotdownloader workshop download -workshop 123456 789012                   # ad-hoc, no bootstrap needed
depotdownloader workshop poll -app 4000                                      # new/changed since the last poll
depotdownloader workshop poll -app 4000 -catalog-only -since 2026-09-01      # deeper re-check, catalog only
depotdownloader workshop refresh -app 4000                                   # re-verify/correct everything known
depotdownloader workshop status -app 4000
depotdownloader workshop status -app 4000 -list -kind ancient -limit 50      # inspect the actual items
depotdownloader workshop status -app 4000 -list -name "Mario|Samus|Metroid"  # regex title search
depotdownloader workshop status -app 4000 -list -banned-only                 # see what refresh found banned
depotdownloader workshop status -app 4000 -only 2956730580 -list -show-history  # one item's full history
```

---

## Legacy Compatibility

The old argument format (without sub-commands) is still supported but deprecated:

```bash
# Old format (deprecated)
depotdownloader -app 730 -depot 731

# New format (recommended)
depotdownloader download -app 730 -depot 731
```

---

## Frequently Asked Questions

### Why am I prompted to enter a 2-factor code every time I run the app?

Your 2-factor code authenticates a Steam session. Use `-remember-password` with your `-username` to persist the login token:

```bash
depotdownloader download -app 730 -username myuser -remember-password
```

### Can I run DepotDownloader while logged into Steam?

Any connection to Steam will be closed if they share a LoginID. Specify a different LoginID with `-loginid`:

```bash
depotdownloader download -app 730 -loginid 12345
```

### Why doesn't my password containing special characters work?

If your password contains special characters, you may need to escape them for your shell. Alternatively, omit the `-password` parameter and you'll be prompted to enter it interactively:

```bash
depotdownloader download -app 730 -username myuser
# Password will be prompted securely
```

### I am getting error 401 or no manifest code returned for old manifests

Try logging in with a Steam account. Anonymous accounts may not have access to old manifests:

```bash
depotdownloader download -app 730 -depot 731 -manifest 12345 -username myuser
```

Steam allows developers to block downloading old manifests, in which case no manifest code is returned even when parameters are correct.

### Why am I getting slow download speeds and frequent connection timeouts?

When downloading old builds, CDN cache servers may not have chunks readily available. Try increasing `-max-downloads`:

```bash
depotdownloader download -app 730 -depot 731 -max-downloads 16
```

### How do I download historical/old versions of games?

Use the `-manifest` parameter with a specific manifest ID:

```bash
depotdownloader download -app 730 -depot 731 -manifest 7617088375292372759
```

To archive multiple versions, use a manifest CSV file:

```bash
depotdownloader download -manifest-csv manifests.csv -manifest-csv-all
```

### How do I validate downloaded content?

For installed files, use `-validate`:
```bash
depotdownloader download -app 730 -validate
```

For raw archives, use the standalone validation commands:
```bash
depotdownloader validate-depot depot/4001 -verbose -threads 16
```

For maximum integrity during download:
```bash
depotdownloader download -app 730 -raw -validate-chunks
```

---

## Examples

### Basic Downloads

```bash
# Download latest version of an app
depotdownloader download -app 730

# Download with authentication
depotdownloader download -app 730 -username myuser -remember-password

# Download specific depot and manifest
depotdownloader download -app 730 -depot 731 -manifest 7617088375292372759
```

### Raw Archive Mode

```bash
# Download in raw format for archival
depotdownloader download -app 4000 -depot 4001 -raw

# Download with verification
depotdownloader download -app 4000 -depot 4001 -raw -raw-verify-chunks

# Download from CSV in raw mode
depotdownloader download -manifest-csv manifests.csv -manifest-csv-all
```

### Workshop Downloads

```bash
# Ad-hoc, a few specific items - see the "workshop" command (Workshop Update Tracking, below)
depotdownloader workshop download -workshop 123456 789012

# A whole app's workshop, tracked - build the catalog once, then download from it
depotdownloader workshop bootstrap -app 4000
depotdownloader workshop download -app 4000
```

### Validation

```bash
# Validate depot offline
depotdownloader validate-depot depot/4001 -verbose -threads 16

# Validate during download
depotdownloader download -app 730 -validate-chunks

# Validate installed files
depotdownloader download -app 730 -validate
```

### Advanced Usage

```bash
# Download multiple platforms
depotdownloader download -app 730 -all-platforms

# Download with file filtering
depotdownloader download -app 730 -filelist important_files.txt

# Download with Lancache
depotdownloader download -app 730 -use-lancache -max-downloads 25

# Download all historical versions from CSV
depotdownloader download -manifest-csv manifests.csv -manifest-csv-all -branch public
```

---

## Getting Help

For general help:
```bash
depotdownloader help
```

For command-specific help:
```bash
depotdownloader help download
depotdownloader help validation
depotdownloader help chunkstore
```

For version information:
```bash
depotdownloader version
