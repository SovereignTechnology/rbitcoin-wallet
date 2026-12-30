# 05: Wallet file format (T4)

Status: draft. Under the plan, this document is accepted only once its probes pass against real Core 32.1 (plan:300).
It covers the plan's T4 row (plan:54) and the wallet-file safety rails (plan:164-169).

## Conventions

- `core:<path>:<line>` is Bitcoin Core v32.1, commit f0de87f04062, at the repo root. `crate:<name>/<path>:<line>` is
  a crate in the local cargo registry. `plan:<line>` is the approved plan.
- "Core" means bitcoind 32.1 unless stated otherwise. "We" and "our implementation" mean rbitcoin-wallet.
- Quoted code is verbatim from the cited line.
- MUST, SHOULD and MAY bind our implementation, never Core. Every requirement has an id `WF-NNN` and a
  "Verified by" line. It names a Core functional test at the tag, a probe (listed at the end), or `roundtrip`.
  A roundtrip runs both ways: Core writes, we read and compare; then we write, Core reads and we compare.
- Byte notation used in the record tables:

| Notation | Meaning | Source |
|---|---|---|
| `u8` | 1 byte | core:src/serialize.h:250 |
| `i32`, `u32` | 4 bytes, little-endian | core:src/serialize.h:65-69, 253-254 |
| `i64`, `u64` | 8 bytes, little-endian | core:src/serialize.h:75-79, 255-256 |
| `bool` | 1 byte, 0 or 1 | core:src/serialize.h:279 |
| `cs(n)` | CompactSize: `n<253` one byte; `<=0xffff` `fd`+u16le; `<=0xffffffff` `fe`+u32le; else `ff`+u64le | core:src/serialize.h:302-324 |
| `str(s)` | `cs(len)` then the bytes, no terminator | core:src/serialize.h:831-834 |
| `vec<T>` | `cs(count)` then each element | core:src/serialize.h:898-910 |
| `pair(a,b)` | `a` then `b`, nothing between | core:src/serialize.h:941-945 |
| `map<K,V>` | `cs(count)` then each `pair(k,v)` in the map's sorted key order | core:src/serialize.h:960-965 |
| `u256` | 32 raw bytes in memory order; RPC/log hex shows them reversed | core:src/uint256.h:110-114, core:src/uint256.cpp:11-17 |
| `pubkey` | `cs(len)` then 33 or 65 bytes; another length reads as an invalid key | core:src/pubkey.h:143-163 |
| `xpub74` | `vec<u8>` of exactly 74 bytes: depth u8, fingerprint 4, child number **big-endian** u32, chaincode 32, compressed pubkey 33 | core:src/wallet/walletdb.cpp:251-253, core:src/pubkey.cpp:385-392, core:src/pubkey.h:19 |

Readers reject a non-canonical CompactSize, and a size above `MAX_SIZE = 0x02000000` when the size counts
elements or bytes (core:src/serialize.h:35, 345-361).

---

## 1. Wallet directory rules

### 1.1 Which directory holds the wallets

- With `-walletdir` set, Core uses that path when it is a directory and the empty path otherwise
  (core:src/wallet/walletutil.cpp:17-23).
- Without it, Core uses the network datadir, plus `/wallets` only if that subdirectory already exists
  (core:src/wallet/walletutil.cpp:24-30).
- The network datadir is the base datadir plus the chain's subdirectory (core:src/common/args.cpp:328-354).
- Core creates `wallets/` only when it creates a new base or network datadir; wallet code never creates it
  (core:src/common/init.cpp:46-63).
- At startup a set `-walletdir` is canonicalised and checked. Each failure has its own error:
  - missing: `Specified -walletdir "%s" does not exist`
  - not a directory: `... is not a directory`
  - relative: `... is a relative path`

  The canonical path then replaces the argument (core:src/wallet/load.cpp:31-50).
- `-walletdir` and `-wallet` are network-only options (core:src/wallet/init.cpp:71, 73).

**WF-001** We MUST resolve the wallet directory with the same rules and error strings, and MUST NOT create
`wallets/` except when creating a new datadir.
Verified by: `wallet_multiwallet.py` (core:test/functional/wallet_multiwallet.py:216-218, 228-247).

### 1.2 Wallet name to path

`GetWalletPath` (core:src/wallet/wallet.cpp:2957-2994) applies these rules in order:

| Rule | Error string (exact) | Line |
|---|---|---|
| The name must equal its `lexically_normal()` form | `Wallet name given as a path must be normalized` | 2961-2964 |
| The first element must not be `.` or `..` | `Wallet name given as a relative path cannot begin with ./ or ../, for wallets not in the walletdir, please use an absolute path.` | 2966-2969 |
| The name must not be the root path | `Wallet name cannot be the root path` | 2971-2974 |
| `path = AbsPathJoin(walletdir, name)`; its `symlink_status` must be not-found, a directory, a symlink to a directory, or a regular file whose name has no directory part | `Invalid -wallet path '%s'. -wallet path should point to a directory where wallet.dat and database/log.?????????? files can be stored, a location where such a directory could be created, or (for backwards compatibility) the name of an existing data file in -walletdir (%s)` | 2976-2992 |

- `AbsPathJoin` returns `base / path`, or `base` when the name is empty (core:src/util/fs.cpp:32-36). An absolute
  name therefore stays absolute; this rests on `std::filesystem` semantics.
- The `.`/`..` and `/` rules are new in the 32.x series (#34544, core:doc/release-notes.md:340-343).
- A SQLite wallet is always the file `<path>/wallet.dat` (core:src/wallet/db.cpp:89-92). The default wallet `""`
  is therefore `<walletdir>/wallet.dat`. The regular-file form in the last rule only ever matches BDB files, and
  those are refused (core:src/wallet/walletdb.cpp:1370-1375).
- `createwallet` and `restorewallet` refuse the empty name with `Wallet name cannot be empty`
  (core:src/wallet/wallet.cpp:389-394, 462-467). `loadwallet` has no such check (core:src/wallet/rpc/wallet.cpp:255-276).
- Loading a wallet that is already loaded fails with `Wallet "<name>" is already loaded.`
  (core:src/wallet/rpc/wallet.cpp:268-271). A concurrent load of the same name fails with `Wallet already loading.`
  (core:src/wallet/wallet.cpp:376-380).
- `MakeDatabase` failures and their errors (core:src/wallet/walletdb.cpp:1329-1403):
  - `Failed to access database path '%s': %s` (1335)
  - `... Data is in ambiguous format.` (1347)
  - `... Path does not exist.` (1354)
  - `... Data is not in recognized format.` (1360)
  - `Failed to create database path '%s'. Database already exists.` (1366)
  - the legacy-wallet refusal (1373)
  - `... Data is not in required format.` (1380)
- Load errors get the prefix `Wallet file verification failed. ` or `Wallet loading failed. `
  (core:src/wallet/wallet.cpp:291, 298). Creation errors get `Wallet file verification failed. ` or
  `Wallet creation failed. ` (core:src/wallet/wallet.cpp:422, 431).

**WF-002** We MUST map names to paths with exactly these rules and return the same composed error strings.
Verified by: `wallet_multiwallet.py` (core:test/functional/wallet_multiwallet.py:340-372, 462-476).

### 1.3 Files in a wallet directory

- The SQLite database reports two files: `wallet.dat` and `wallet.dat-journal`
  (core:src/wallet/sqlite.h:159-165).
- Core's documentation says the journal is usually created at start and deleted on shutdown, and that "A user
  *must keep it as safe* as the `wallet.dat` file" (core:doc/files.md:97-98).
- Every database open creates a temporary file `.tmp_<random u64>` in the wallet directory, as a writability test,
  and removes it (core:src/wallet/sqlite.cpp:261-266, core:src/util/fs_helpers.cpp:326-345).
- No code under `core:src/wallet/` takes a directory lock. The only `.lock` files are the datadir and blocksdir
  locks (§8; core:src/init.cpp:1230-1246).
- Core never deletes unknown files in a wallet directory. A restore leaves a stray file in place
  (core:test/functional/wallet_backup.py:132-139).

**WF-003** We MUST treat `wallet.dat` and `wallet.dat-journal` as one unit. Outside the SQLite API, we MUST NOT
copy, move or back up `wallet.dat` while a `wallet.dat-journal` exists (WF-171). Verified by: probe:journal-life,
probe:kill9.

### 1.4 How `listwalletdir` finds wallets

`ListDatabases` walks the wallet directory recursively (core:src/wallet/db.cpp:23-73):

- A directory is listed as a wallet when its `wallet.dat` passes `IsSQLiteFile` (or `IsBDBFile`, listed as
  `bdb` with a migration warning). The name is the path relative to the wallet directory.
- A top-level regular file named `wallet.dat` is listed as the wallet `""`.
- Other top-level regular files are listed only if they are BDB files, and never with extension `.bak`.
- Regular files deeper than the top level are ignored.

`IsSQLiteFile` (core:src/wallet/db.cpp:119-151) requires all of the following:

- the file exists and is at least 512 bytes;
- its first 16 bytes are `SQLite format 3\0`;
- the 4 bytes at offset 68 equal the network's message-start bytes.

It reads the file through a separate `std::ifstream` and closes it again (core:src/wallet/db.cpp:132-140). The
RPC adds a warning only for `bdb` entries (core:src/wallet/rpc/wallet.cpp:172-182).

**WF-004** Our `listwalletdir` MUST use the same walk and the same `IsSQLiteFile` test. It MUST NOT open the
`wallet.dat` of a wallet this process has loaded; it reports those from memory instead (see WF-177). The crate
`rbw-walletdir` has the walk and the test without SQLite, for the launcher (`07-launcher.md` LA-202).
Verified by: `wallet_multiwallet.py` (core:test/functional/wallet_multiwallet.py:87, 113-118, 181-205), probe:lock-drop.

### 1.5 `settings.json`, `load_on_startup`, `-wallet=`

- The path is `<network datadir>/settings.json`, or `-settings`. `-nosettings` disables the file
  (core:src/common/args.cpp:436-449).
- Writes go to `<path>.tmp` and are then renamed over the file (core:src/common/args.cpp:485-503).
- The file is one JSON object. Its first key is `"_warning_"`, with the text
  `This file is automatically generated and updated by Bitcoin Core. Please do not edit this file while the node
  is running, as any changes might be ignored or overwritten.`; the other settings follow in sorted key order.
  The file is printed with indent 4 plus a trailing newline (core:src/common/settings.cpp:122-151,
  `CLIENT_NAME` at core:CMakeLists.txt:29).
- When reading, the `_warning_` key is dropped and duplicate keys are an error
  (core:src/common/settings.cpp:105-119).
- The wallet list is the key `"wallet"`, an array of name strings:
  - `load_on_startup=true` appends the name unless it is already present (core:src/wallet/wallet.cpp:99-110).
  - `false` removes every equal string. If the name is `""` and the setting is absent, `false` writes an empty
    array, which suppresses autoload of the default wallet (core:src/wallet/wallet.cpp:112-132).
  - null leaves the setting unchanged (core:src/wallet/wallet.cpp:134-146).
  - A failed update is a warning, not an error (core:src/wallet/wallet.cpp:140-145).
- The startup list is `getSettingsList("wallet")`. It merges forced settings, command-line `-wallet`,
  `settings.json` and `bitcoin.conf` (core:src/common/settings.cpp:210-253; core:src/wallet/load.cpp:81, 123).
  - A non-string entry is an init error (core:src/wallet/load.cpp:82-86).
  - A duplicate path gives `Ignoring duplicate -wallet %s.` (core:src/wallet/load.cpp:89-92).
  - A missing path gives `Skipping -wallet path that doesn't exist. ...` (core:src/wallet/load.cpp:102-104).
  - When no `wallet` setting exists and `<walletdir>/wallet.dat` opens, `""` is loaded without being written
    (core:src/wallet/load.cpp:61-74).

**WF-005** We MUST read and write `settings.json` with this shape and these semantics, through a temp file and
rename. Verified by: `wallet_startup.py` (core:test/functional/wallet_startup.py:67-90, 97-110), probe:settings-shape.

### 1.6 `backupwallet`

`BackupWallet` writes the best-block records first (core:src/wallet/wallet.cpp:3372-3376). It then:

1. opens the destination with `sqlite3_open` (default flags: an existing file is opened, a missing one is created);
2. copies every page with `sqlite3_backup_step(backup, -1)` (core:src/wallet/sqlite.cpp:356-381).

A backup aimed at the source wallet's file or directory fails with `backup failed`
(core:test/functional/wallet_backup.py:262-271).

**WF-006** Our `backupwallet` MUST produce a complete SQLite copy through the SQLite backup API (or an equivalent
that holds the wallet's lock) and MUST refuse the source's own file or directory. Verified by: `wallet_backup.py`,
probe:backup.

### 1.7 `restorewallet`

`RestoreWallet` (core:src/wallet/wallet.cpp:459-536) works in this order:

1. Reject the empty name (462-467).
2. Compute `walletdir/name`, **without** `GetWalletPath` validation (473).
3. If the backup is missing: `Backup file does not exist` (480-484).
4. If the target exists as a file: `Failed to restore wallet. Database file exists '%s'.` (488-493).
5. If the target directory already holds `wallet.dat`: `Failed to restore wallet. Database file exists in '%s'.`
   (496-500).
6. Otherwise create the directory; failure gives `Failed to restore database path '%s'.` (502-508).
7. Copy with `copy_options::none`, which never overwrites (512).
8. Load normally (514-516). If the load fails, remove the copied file and any directory created in step 6
   (523-532).

Name validation and the format checks of §2 therefore happen only at step 8. Restore copies `wallet.dat` only,
never a journal.

**WF-007** Our `restorewallet` MUST keep this order and these strings. It MUST NOT overwrite, and MUST remove
exactly what it created when the load fails, unless another program is at the wallet by then: it takes its turn with
the others (WF-172). It MUST refuse when the copies that are kept of that wallet (WF-170) cannot be listed before it
copies: it could not tell the one that its load makes from them. It SHOULD validate the name before copying, while
still reporting Core's composed error string. The wallet process removes the files it copied; the folder, which it
made before it was confined, the launcher removes (`07` LA-205). Verified by: `wallet_backup.py`
(core:test/functional/wallet_backup.py:94-168; skipped in the lab, `conformance/inventory.toml`); the files:
`what_is_restored_is_taken_away` (`rbw-walletdb` `rails/tests.rs`), and that they stay:
`a_restored_wallet_of_another_process` (`rbw-walletdb` `tests/process.rs`); the copies:
`a_restore_that_cannot_list_the_copies` (`rbw-walletdb` `rails/tests.rs`); the folder: the spawn tests
`the_launcher_opens_the_files_that_wallet_calls_name` and
`a_call_that_opens_no_wallet_leaves_no_folder_made_for_it` (`rbw-launcher`).

**Provenance.** `restorewallet` MUST carry a `warnings` entry: the wallet came from the caller-supplied file, and its keys
are whatever that file holds. The line is added to the call's `warnings` array (the caller sees it, the GUI shows it, see
`08` GU-913) and one line is written to the wallet's log naming no path and no key. Core has no such warning.

### 1.8 `-walletcrosschain`

- The default is false (core:src/wallet/wallet.h:135). The option is debug-only (core:src/wallet/init.cpp:82).
- When it is off, the load fails when the last hash of the stored locator differs from the chain's genesis hash:
  `Wallet files should not be reused across chains. Restart bitcoind with -walletcrosschain to override.`
  (core:src/wallet/wallet.cpp:3239-3251).
- The check needs a non-empty locator and a known chain height.

**WF-008** We MUST apply the same check with the same string. Verified by: `wallet_crosschain.py`.

---

## 2. SQLite container

### 2.1 How Core opens the file

`SQLiteDatabase::Open` (core:src/wallet/sqlite.cpp:256-347) runs these steps in order:

| # | Action | Line |
|---|---|---|
| 0 | Once per process: `sqlite3_config(SQLITE_CONFIG_LOG, ...)`, `SQLITE_CONFIG_SERIALIZED`, `sqlite3_initialize()` | 122-141 |
| 1 | `flags = SQLITE_OPEN_FULLMUTEX \| SQLITE_OPEN_READWRITE \| SQLITE_OPEN_CREATE` (no `SQLITE_OPEN_URI`, no `NOFOLLOW`) | 258 |
| 2 | Create the directory; `IsDirWritable` (temp file) | 261-266 |
| 3 | `sqlite3_open_v2(path, &db, flags, nullptr)`: default VFS | 268 |
| 4 | `sqlite3_extended_result_codes(db, 1)`; optional SQL tracing | 272-282 |
| 5 | Refuse if `sqlite3_db_readonly` | 285-287 |
| 6 | `PRAGMA locking_mode = exclusive` | 291 |
| 7 | `BEGIN EXCLUSIVE TRANSACTION`, then `COMMIT` | 293-300 |
| 8 | `PRAGMA fullfsync = true` | 303 |
| 9 | `PRAGMA synchronous = OFF` only with `-unsafesqlitesync` | 305-309 |
| 10 | Look up `SELECT name FROM sqlite_master WHERE type='table' AND name='main'` | 314-329 |
| 11 | Only when the table is missing: `CREATE TABLE`, then `PRAGMA application_id`, then `PRAGMA user_version` | 332-346 |

- Core never sets `journal_mode`, `busy_timeout`, `page_size`, `auto_vacuum` or `encoding` (none of them appear in
  core:src/wallet/sqlite.cpp). A search of `core:src/wallet/` finds no `busy_timeout` either.
- `-unsafesqlitesync` is debug-only and only for tests (core:src/wallet/init.cpp:79, core:src/wallet/db.cpp:153-157).
- With step 11, Core **writes** to a file that has a SQLite header and the right application id but no `main`
  table: it creates the table and stamps both header fields.

SQLite itself acts on the file at the first read, before any statement of ours can check it:

- It plays back a hot journal when it first takes a shared lock
  (crate:libsqlite3-sys-0.41.0/sqlite3/sqlite3.c:65627, 65655, 65729). A journal is hot when it exists, no
  process holds a RESERVED or greater lock, the database is not empty, and the journal's first byte is not 0
  (crate:libsqlite3-sys-0.41.0/sqlite3/sqlite3.c:65476-65486).
- It switches to WAL on its own when header byte 19 is 2 (crate:libsqlite3-sys-0.41.0/sqlite3/sqlite3.c:77489-77511).

**WF-019** Opening an existing wallet MUST follow this order:

0. Apply the filesystem rule of WF-174 (`statfs` on the wallet directory).
1. Read the raw header bytes of `wallet.dat` with plain file I/O, before any SQLite handle on it exists, and
   close that descriptor before SQLite opens the file. Check bytes 0-15, 18-19, 60-63 and 68-71 (WF-020, WF-024).
   This is the only moment a plain open of the file is allowed, because we hold no lock on it yet (WF-177).
2. Ask with `F_GETLK` whether another process holds one of SQLite's locks on the file (the 512 bytes from
   `PENDING_BYTE`, crate:libsqlite3-sys-0.41.0/sqlite3/sqlite3.c:16998-17004). If so, refuse with Core's lock error: a
   wallet that Core has open and has written to has a journal as well, and the user is to hear about the lock. Core's
   tests expect that text. Then apply the journal rule (WF-171).
3. Make the copy and run the audit (WF-170).
4. Only then call `sqlite3_open_v2` on the original (WF-021, WF-023). Once the lock is held, check that the records are
   the audited copy's: the file was not locked between the two.

No step may be skipped or reordered. A failure at any step refuses the wallet before SQLite has touched the
original. Verified by: probe:restore-hostile, probe:kill9.

### 2.2 Verification on open

`Verify` runs only when `DatabaseOptions::verify` is set (core:src/wallet/sqlite.cpp:712). The default is true
(core:src/wallet/db.h:176), and the RPC `loadwallet` keeps it (core:src/wallet/rpc/wallet.cpp:259-262). The
startup verify pass sets it (core:src/wallet/load.cpp:99); the startup load pass then reopens with it off
(core:src/wallet/load.cpp:137). `Verify` (core:src/wallet/sqlite.cpp:191-246):

```
uint32_t net_magic = ReadBE32(Params().MessageStart().data());
if (app_id != net_magic) {
    error = strprintf(_("SQLiteDatabase: Unexpected application id. Expected %u, got %u"), net_magic, app_id);
```
(core:src/wallet/sqlite.cpp:199-201)

- `user_version` must equal `WALLET_SCHEMA_VERSION = 0` (core:src/wallet/sqlite.cpp:27). Otherwise:
  `SQLiteDatabase: Unknown sqlite wallet schema version %d. Only version %d is supported` (core:src/wallet/sqlite.cpp:206-212).
- `PRAGMA integrity_check` must return only `ok` rows. Otherwise: `Failed to verify database` followed by the
  rows (core:src/wallet/sqlite.cpp:214-245).
- A verify failure yields `FAILED_VERIFY` (core:src/wallet/sqlite.cpp:712-715).

### 2.3 Schema (verbatim)

```
CREATE TABLE main(key BLOB PRIMARY KEY NOT NULL, value BLOB NOT NULL)
```
(core:src/wallet/sqlite.cpp:333)

Statements Core uses:

| Purpose | SQL (verbatim) | Line |
|---|---|---|
| read | `SELECT value FROM main WHERE key = ?` | sqlite.cpp:153 |
| insert (fails if the key exists) | `INSERT INTO main VALUES(?, ?)` | sqlite.cpp:154 |
| overwrite | `INSERT or REPLACE into main values(?, ?)` | sqlite.cpp:155 |
| delete | `DELETE FROM main WHERE key = ?` | sqlite.cpp:156 |
| delete by prefix | `DELETE FROM main WHERE instr(key, ?) = 1` | sqlite.cpp:157 |
| full scan (dump) | `SELECT key, value FROM main` | sqlite.cpp:612 |
| prefix scan | `SELECT key, value FROM main WHERE key >= ? AND key < ?` (end = prefix + 1; no upper bound for an all-`ff` prefix) | sqlite.cpp:625-649 |

- Every parameter is bound with `sqlite3_bind_blob`. An empty value binds `""` with length 0, never NULL, because
  a NULL "would mess up SQL comparisons" (core:src/wallet/sqlite.cpp:63-70).
- SQLite orders values NULL, then numbers, then TEXT, then BLOB by `memcmp`, and "the string is less" in a
  TEXT/BLOB comparison (crate:libsqlite3-sys-0.41.0/sqlite3/sqlite3.c:93582-93584, 93647).
- So a key stored as TEXT is never equal to Core's BLOB parameter, and it sorts below every prefix range Core
  scans: Core will not see it.

### 2.4 `application_id` and `user_version`

- On creation Core runs `PRAGMA application_id = <ReadBE32(message start) cast to int32, in decimal>`
  (core:src/wallet/sqlite.cpp:338-342).
- SQLite stores `user_version` (meta 6) at header offset 36+6·4 = 60 and `application_id` (meta 8) at offset
  36+8·4 = 68, as big-endian 4-byte values (crate:libsqlite3-sys-0.41.0/sqlite3/sqlite3.c:17498, 17500, 84668, 84697).
- `IsSQLiteFile` compares the raw bytes at offset 68 with the message start (core:src/wallet/db.cpp:134-150). On
  disk, bytes 68-71 are therefore exactly the network's message start.

| Network | Message start | `application_id` (u32) | as int32 | Source |
|---|---|---|---|---|
| main | `f9 be b4 d9` | 4190024921 | -104942375 | core:src/kernel/chainparams.cpp:149-152 |
| testnet3 | `0b 11 09 07` | 185665799 | 185665799 | core:src/kernel/chainparams.cpp:274-277 |
| testnet4 | `1c 16 3f 28` | 471220008 | 471220008 | core:src/kernel/chainparams.cpp:381-384 |
| signet | first 4 bytes of SHA256d(`vec<u8>` signet challenge) | per challenge | | core:src/kernel/chainparams.cpp:529-533 |
| regtest | `fa bf b5 da` | 4206867930 | -88099366 | core:src/kernel/chainparams.cpp:620-623 |

For signet:

```
HashWriter h{};
h << consensus.signet_challenge;
uint256 hash = h.GetHash();
std::copy_n(hash.begin(), 4, pchMessageStart.begin());
```
(core:src/kernel/chainparams.cpp:530-533)

- The challenge is a `std::vector<uint8_t>` (core:src/consensus/params.h:141), so the hash covers `cs(len)` plus
  the bytes. `HashWriter::GetHash` is double SHA-256 (core:src/hash.h:120-128).
- A wallet made on one custom signet is "not in recognized format" on a signet with a different challenge.

**WF-020** We MUST create files with this `application_id` and `user_version = 0`, and MUST refuse a mismatch with
Core's strings. Verified by: probe:header, `wallet_backup.py` (an invalid file is refused,
core:test/functional/wallet_backup.py:94-102).

### 2.5 Locking, second opener, journal

- `locking_mode=exclusive` followed by `BEGIN EXCLUSIVE; COMMIT` takes the exclusive lock and keeps it until close
  (core:src/wallet/sqlite.cpp:289-300). A second opener, in another process, fails at that `BEGIN EXCLUSIVE` with
  `SQLiteDatabase: Unable to obtain an exclusive lock on the database, is it being used by another instance of
  Bitcoin Core?` (core:src/wallet/sqlite.cpp:295).
- Core installs no busy handler (2.1), so the failure is immediate.
- Tests: core:test/functional/wallet_multiwallet.py:254-259, 453-460; core:test/functional/feature_filelock.py:51.
- The lock is a POSIX advisory lock. SQLite's own source states:
  > If you close a file descriptor that points to a file that has locks, all locks on that file that are owned by
  > the current process are released.

  (crate:libsqlite3-sys-0.41.0/sqlite3/sqlite3.c:43155-43157)
- SQLite coordinates connections within one process through its own per-inode table
  (crate:libsqlite3-sys-0.41.0/sqlite3/sqlite3.c:43133-43149). Only connections made through the same SQLite
  library instance share that table.
- Core itself opens and closes `wallet.dat` through `std::ifstream` in `IsSQLiteFile`
  (core:src/wallet/db.cpp:129-141), and through another `std::ifstream` in `IsBDBFile` (core:src/wallet/db.cpp:94-117).
  Two paths reach them while a wallet is loaded:
  - `listwalletdir`: `ListDatabases` runs both checks on every `<dir>/wallet.dat` under the wallet directory,
    loaded wallets included (core:src/wallet/db.cpp:23-73).
  - `loadwallet`: the "already loaded" check compares only the name string (core:src/wallet/rpc/wallet.cpp:268-271),
    and the loading set does too (core:src/wallet/wallet.cpp:374-385). The same wallet named another way, for
    example by its absolute path, reaches `MakeDatabase` (core:src/wallet/wallet.cpp:2996-3005), which runs both
    checks on the file before it tries to open it (core:src/wallet/walletdb.cpp:1342-1345).
- **Why a lock alone is not enough.** Take this sequence:
  1. Core runs with `-walletdir=/W`, outside any datadir we lock, and has wallet `/W/x` loaded.
  2. `listwalletdir`, or a `loadwallet` by another name, closes a second descriptor on `/W/x/wallet.dat`. By the
     POSIX rule quoted above, that close can drop Core's own lock.
  3. SQLite in Core still believes it holds the lock, because exclusive mode never asks for it again.
  4. We take the exclusive lock successfully.
  5. WF-174's check from a second process fails to lock, because we now hold the lock, so the check passes.
  6. Both programs write the same file.

  Measured on Bitcoin Core 32.1 (`probe:lock-drop`): with a wallet loaded, a second
  process is refused (`database is locked`); after Core's own `listwalletdir`, the same second process obtains
  an EXCLUSIVE lock on that wallet, and still does after Core has written to it again and after a
  `loadwallet` of the same name (which fails with -35). Core does not take the lock back. A `loadwallet` by the
  absolute path of the same wallet, refused with -4, has the same effect, and so it is with a `-walletdir` outside
  the datadir. Throughout, the
  journal file exists with a zeroed header. The rails that stand against this are the journal rule (WF-171 with the open
  marker of WF-172), the filesystem rule (WF-174) and the datadir lock where Core and we share a datadir (WF-150).
  None of them is sufficient alone; see the residual in WF-171.
- Journal: Core never changes `journal_mode`, so the SQLite default rollback journal is used unless the file
  header says WAL. When header byte 19 equals 2, SQLite opens the file in WAL mode on its own
  (crate:libsqlite3-sys-0.41.0/sqlite3/sqlite3.c:77489-77511). WAL is a property stored in the file: one writer
  setting it would move Core to WAL as well.
- In exclusive locking mode with a rollback journal, a finished write transaction keeps the journal file and
  zeroes its header instead of deleting it (crate:libsqlite3-sys-0.41.0/sqlite3/sqlite3.c:62437-62441).
  - Only the 28-byte header is zeroed; the rest of the file is left as it was. Truncation happens only with a
    `journal_size_limit`, which defaults to -1, meaning no limit (crate:libsqlite3-sys-0.41.0/sqlite3/sqlite3.c:61711-61721,
    62343-62347, 16916-16923, 66023).
  - The journal holds each page's content as it was before the transaction changed it
    (crate:libsqlite3-sys-0.41.0/sqlite3/sqlite3.c:60322-60324). After commit, those old page images stay in the file.
  - Measured on Core 32.1 (probe:journal-life, `conformance/probes/STATUS.md`): `wallet.dat-journal` exists
    while the wallet is loaded and is gone after a clean stop. This matches the file note "usually created at start
    and deleted on shutdown" (core:doc/files.md:98).
- `synchronous`: Core leaves the SQLite default, which is FULL (2) unless built with `SQLITE_EXTRA_DURABLE`
  (crate:libsqlite3-sys-0.41.0/sqlite3/sqlite3.c:18751-18776). It sets OFF only for `-unsafesqlitesync`.

### 2.6 Batches and transactions

- A `WalletBatch` statement outside `TxnBegin` is its own autocommit transaction (core:src/wallet/walletdb.h:190-194;
  core:src/wallet/sqlite.cpp:496-551).
- `TxnBegin`, `TxnCommit` and `TxnAbort` issue `BEGIN TRANSACTION`, `COMMIT TRANSACTION` and
  `ROLLBACK TRANSACTION`. One semaphore per database serialises writers (core:src/wallet/sqlite.cpp:664-705).
- A batch destroyed with an open transaction rolls back and logs `SQLiteBatch: Batch closed unexpectedly without
  the transaction being explicitly committed or aborted`. If the rollback fails, the connection is closed and
  reopened (core:src/wallet/sqlite.cpp:418-468).
- Atomic units in Core that use a transaction:
  - descriptor setup (core:src/wallet/wallet.cpp:3681-3684);
  - `encryptwallet` (core:src/wallet/wallet.cpp:876-904);
  - each keypool top-up (core:src/wallet/scriptpubkeyman.cpp:1100-1107);
  - `RunWithinTxn` users (core:src/wallet/walletdb.cpp:1228-1255);
  - `createfromdump` (core:src/wallet/dump.cpp:209, 266-271).
- Not atomic:
  - `WriteBestBlock` is two separate autocommits (core:src/wallet/walletdb.cpp:187-191);
  - the post-load writes of §7 are separate;
  - the descriptor-cache upgrade "is not atomic" by its own comment (core:src/wallet/walletdb.cpp:1202-1203).
- `Rewrite` is `VACUUM` (core:src/wallet/sqlite.cpp:349-354). It runs after `encryptwallet`
  (core:src/wallet/wallet.cpp:916-918).
- `Close` is `sqlite3_close`; there is no extra flush (core:src/wallet/sqlite.cpp:383-390, 405).

### 2.7 Constraints on a second implementation using rusqlite

Facts about the crates:

- rusqlite's default open flags are `SQLITE_OPEN_READ_WRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_NO_MUTEX |
  SQLITE_OPEN_URI` (crate:rusqlite-0.44.0/src/lib.rs:1300-1307).
- Every connection gets `sqlite3_busy_timeout(db, 5000)` (crate:rusqlite-0.44.0/src/inner_connection.rs:91).
- `SQLITE_OPEN_NOFOLLOW` exists (crate:rusqlite-0.44.0/src/lib.rs:1292).
- libsqlite3-sys bundles SQLite 3.55.0 (crate:libsqlite3-sys-0.41.0/sqlite3/sqlite3.h:149-150), compiled with
  (crate:libsqlite3-sys-0.41.0/build.rs:199-218):
  - `SQLITE_DEFAULT_FOREIGN_KEYS=1`
  - `SQLITE_ENABLE_LOAD_EXTENSION=1`
  - `SQLITE_USE_URI`
  - FTS3/FTS5, JSON1, RTREE, STAT4, DBSTAT
  - no `SQLITE_DQS`, so the default `DQS=3` applies (crate:libsqlite3-sys-0.41.0/sqlite3/sqlite3.c:196132-196133)
- Extra flags go through `LIBSQLITE3_FLAGS` (`-D`/`-U`/`SQLITE_*`) (crate:libsqlite3-sys-0.41.0/build.rs:378-388).
- Core's depends build is SQLite 3500400 (3.50.4) with `-DSQLITE_DQS=0 -DSQLITE_OMIT_LOAD_EXTENSION
  -DSQLITE_OMIT_SHARED_CACHE -DSQLITE_OMIT_JSON -DSQLITE_LIKE_DOESNT_MATCH_BLOBS ...` and FTS4/FTS5/RTREE
  disabled (core:depends/packages/sqlite.mk:2, 9-15).

| Id | Requirement | Grounds | Verified by |
|---|---|---|---|
| **WF-021** | Open with explicit flags `READWRITE \| FULLMUTEX \| NOFOLLOW` (no `CREATE` unless creating, never `URI`, never `MEMORY`), from an absolute path | Core's flags (2.1); rusqlite defaults add `URI` | probe:own-build |
| **WF-022** | Set `busy_timeout = 0` so a second opener fails at once, as Core's does | 2.5; rusqlite's 5000 ms | `wallet_multiwallet.py` lock cases run against us |
| **WF-023** | Run `locking_mode=EXCLUSIVE`, then `BEGIN EXCLUSIVE; COMMIT` before any read of records; failure ⇒ Core's lock error string | core:src/wallet/sqlite.cpp:289-300 | `feature_filelock.py`, `wallet_multiwallet.py` |
| **WF-024** | Rollback journal only. Never set `journal_mode` to WAL, MEMORY or OFF. Refuse to open a file whose header bytes 18/19 are not `01 01`, and any file with a `wallet.dat-wal` beside it: when that file exists SQLite opens it whatever the header says (crate:libsqlite3-sys-0.41.0/sqlite3/sqlite3.c:63700-63728) | WAL persists in the file (2.5) | probe:header |
| **WF-025** | `synchronous` FULL (never OFF); `fullfsync=true` | 2.1, 2.5 | probe:own-build |
| **WF-026** | Bind every key and value as BLOB (never TEXT, never NULL), with the empty value as `X''` | 2.3 | roundtrip |
| **WF-027** | One connection per wallet file per process, all through one SQLite library instance (one statically linked copy, no second SQLite in the process) | per-inode lock table (2.5) | probe:lock-drop |
| **WF-028** | Build SQLite with extension loading removed and `SQLITE_DQS=0`, and confirm at runtime through `PRAGMA compile_options` | Core's build omits extensions; ours enables them by default | probe:own-build |
| **WF-029** | On every open set `SQLITE_DBCONFIG_DEFENSIVE=1`, `SQLITE_DBCONFIG_TRUSTED_SCHEMA=0`, `ENABLE_TRIGGER=0`, `ENABLE_VIEW=0`, `ENABLE_LOAD_EXTENSION=0` | knobs exist (crate:libsqlite3-sys-0.41.0/sqlite3/sqlite3.c:3052, 3054, 3059, 3064, 3066); the file may be hostile (§10) | probe:own-build |
| **WF-030** | Never run `VACUUM` or any schema change on a file we did not create, except `VACUUM` after `encryptwallet`, as Core does, and before it (WF-179). Never let the backup API write to a wallet file: it reads one, for `backupwallet` (2.6) and for the copy after our own crash (WF-170) | 2.6 | roundtrip |
| **WF-031** | On every open set `temp_store = MEMORY` (ours; Core keeps SQLite's default). SQLite's temporary data then stays in the process's memory: the copy `VACUUM` makes, statement journals, and sorts and transient indices that outgrow the page cache. With the default, that data goes to a temporary file in the first writable one of `SQLITE_TMPDIR`, `TMPDIR`, `/var/tmp`, `/usr/tmp`, `/tmp` and `.`. The wallet process may make no file there (`06` §7). Until 2026-12-20 the `VACUUM` after `encryptwallet` of a wallet bigger than the page cache therefore failed, and the free space of the file kept the unencrypted keys. The wallet's records, keys among them, must not go there either. A failed rewrite is a warning in `debug.log`, where Core says nothing | `SQLITE_TEMP_STORE` 1, a file unless the pragma says otherwise, and the directories (crate:libsqlite3-sys-0.41.0/sqlite3/sqlite3.c:16010, 48193-48220); the wallet process's path domain (`06` §7) | `crates/rbw-walletdb/tests/confined.rs` (a rewrite of an 8 MiB wallet under the wallet process's confinement), `the_settings_of_a_connection` |

---

## 3. Key and value encoding

- A record key is the serialized type string, `str(type)`, followed by the serialized key fields. `WriteIC`
  serializes `std::make_pair(type, fields)` and a pair is plain concatenation
  (core:src/wallet/walletdb.h:199-206; core:src/serialize.h:941-945).
- The value is the serialized object.
- `SQLiteBatch` stores the serialized bytes as BLOBs unchanged (core:src/wallet/sqlite.cpp:70, 496-551).
- The loader finds records with a prefix scan on `str(type)` (core:src/wallet/walletdb.cpp:472-514). It asserts
  that the decoded type string equals the expected one (core:src/wallet/walletdb.cpp:497). The CompactSize length
  byte keeps `key` (`03 6b6579`) from matching `keymeta` (`07 6b65796d657461`).
- Integers are little-endian with fixed widths (Conventions table). `int` and `unsigned int` fields are 4 bytes.
- `CTransaction` "with witness" (core:src/primitives/transaction.h:242-269):
  1. `i32` version;
  2. if any input has a witness, `00` marker and `01` flags;
  3. `vec` of inputs, then `vec` of outputs;
  4. the witness stacks, if flagged;
  5. `u32` locktime.
- `CBlockLocator` (core:src/primitives/block.h:118-138):

```
static constexpr int DUMMY_VERSION = 70016;
...
    int nVersion = DUMMY_VERSION;
    READWRITE(nVersion);
    READWRITE(obj.vHave);
```

  That is `i32` 70016 (`80 11 01 00`) followed by `vec<u256>`.
- `COutPoint`, as used in `lockedutxo`, is written as `pair(u256 txid, u32 n)` (core:src/wallet/walletdb.cpp:294).
- `CPrivKey` is a `vec<u8>` holding DER: 214 bytes for compressed keys, 279 for uncompressed
  (core:src/key.h:28, 45-46; core:src/key.cpp:97-158, 171-182).

The type-string prefixes (`cs(len)` followed by ASCII), for searching raw dumps:

| Type | Prefix hex | Type | Prefix hex |
|---|---|---|---|
| walletdescriptor | `10 77616c6c657464657363726970746f72` | tx | `02 7478` |
| walletdescriptorcache | `15 …6361636865` | wtxvariant | `0a 77747876617269616e74` |
| walletdescriptorlhcache | `17 …6c686361636865` | name | `04 6e616d65` |
| walletdescriptorkey | `13 …6b6579` | purpose | `07 707572706f7365` |
| walletdescriptorckey | `14 …636b6579` | destdata | `08 6465737464617461` |
| activeexternalspk | `11 61637469766565787465726e616c73706b` | lockedutxo | `0a 6c6f636b65647574786f` |
| activeinternalspk | `11 616374697665696e7465726e616c73706b` | flags | `05 666c616773` |
| mkey | `04 6d6b6579` | version | `07 76657273696f6e` |
| bestblock | `09 62657374626c6f636b` | orderposnext | `0c 6f72646572706f736e657874` |
| bestblock_nomerkle | `12 62657374626c6f636b5f6e6f6d65726b6c65` | | |

**WF-040** Our codec MUST produce byte-identical keys and values for every record we write, and MUST reject
non-canonical CompactSizes and trailing bytes in any field it parses. Rejecting trailing bytes is stricter than
Core: `LoadRecords` never checks that a value was fully consumed (core:src/wallet/walletdb.cpp:486-505). So a file
from a future Core that appends fields to a record is refused by us. This is a deliberate deviation (§10.3).
Verified by: roundtrip, probe:create-default.

---

## 4. Record types

### 4.1 Inventory

`DBKeys` at the tag defines 32 type strings (core:src/wallet/walletdb.cpp:32-63). `LEGACY_TYPES` is
`{ckey, cscript, defaultkey, hdchain, keymeta, key, wkey, pool, watchmeta, watchs}`
(core:src/wallet/walletdb.cpp:64).

| Type | Descriptor wallet | 32.1 reads (where) | 32.1 writes (where) |
|---|---|---|---|
| walletdescriptor | yes | walletdb.cpp:759-925 | walletdb.cpp:244-247 |
| walletdescriptorcache | yes | walletdb.cpp:786-818 | walletdb.cpp:249-261 |
| walletdescriptorlhcache | yes | walletdb.cpp:820-836 | walletdb.cpp:263-268 |
| walletdescriptorkey | yes | walletdb.cpp:840-883 | walletdb.cpp:227-233 |
| walletdescriptorckey | yes | walletdb.cpp:886-905 | walletdb.cpp:235-242 |
| activeexternalspk, activeinternalspk | yes | walletdb.cpp:1090-1117 | walletdb.cpp:215-225 |
| mkey | yes | walletdb.cpp:404-429, 1119-1132 | walletdb.cpp:169-177 |
| tx | yes | walletdb.cpp:1019-1050 | walletdb.cpp:99-124 |
| wtxvariant | yes (new) | walletdb.cpp:988-1017 | walletdb.cpp:116-119 |
| name, purpose | yes | walletdb.cpp:932-958 | walletdb.cpp:77-97 |
| destdata | yes | walletdb.cpp:960-983 | walletdb.cpp:1257-1278 |
| lockedutxo | yes | walletdb.cpp:1052-1061 | walletdb.cpp:292-300 |
| orderposnext | yes | walletdb.cpp:1063-1075 | walletdb.cpp:210-213 |
| flags | yes | walletdb.cpp:447-463 | walletdb.cpp:1280-1283 |
| version | yes | walletdb.cpp:1142-1144 | walletdb.h:283 |
| bestblock, bestblock_nomerkle | yes | walletdb.cpp:193-197 | walletdb.cpp:187-191 |
| minversion, acentry, settings | tolerated, inert | never | never |
| ckey, cscript, defaultkey, hdchain, keymeta, key, wkey, pool, watchmeta, watchs | **no** ⇒ `UNEXPECTED_LEGACY_ENTRY` | legacy path only | migration only |
| any other type | tolerated, ignored | never | never |

The inert row rests on a search: `MINVERSION`, `ACENTRY` and `DBKeys::SETTINGS` appear only in their definitions
(core:src/wallet/walletdb.h:60, 75; core:src/wallet/walletdb.cpp:32, 47, 53).

`HasLegacyRecords` checks every `LEGACY_TYPES` prefix (core:src/wallet/walletdb.cpp:522-542). In a wallet with the
DESCRIPTORS flag, any hit makes Core log `Error: Unexpected legacy entry found in descriptor wallet %s. The wallet
might have been tampered with or created with malicious intent.` and return `UNEXPECTED_LEGACY_ENTRY`
(core:src/wallet/walletdb.cpp:549-554). The user sees `Unexpected legacy entry in descriptor wallet found. ...`
(core:src/wallet/wallet.cpp:2416-2454; test core:test/functional/wallet_descriptor.py:263-272).

**WF-050** We MUST refuse a wallet that contains any `LEGACY_TYPES` record. We MUST preserve, never rewrite and
never delete records of the inert and unknown types. Our own writer MUST NOT create inert or unknown types.
Verified by: `wallet_descriptor.py`, probe:unknown-record.

### 4.2 `walletdescriptor` and the descriptor id

| Part | Layout |
|---|---|
| Key | `str("walletdescriptor")` `u256 id` (core:src/wallet/walletdb.cpp:244-247) |
| Value | `str(descriptor)` `u64 creation_time` `i32 next_index` `i32 range_start` `i32 range_end` |

```
std::string descriptor_str = descriptor->ToString();
s << descriptor_str << creation_time << next_index << range_start << range_end;
```
(core:src/wallet/walletutil.h:107-108; the field types are at core:src/wallet/walletutil.h:66-68, 76)

The stored string:

- `ToString()` with its default `compat_format=false` builds the PUBLIC form and appends the checksum
  (core:src/script/descriptor.h:119; core:src/script/descriptor.cpp:998-1003).
- PUBLIC keeps each key's hardened marker as it was parsed (`'` or `h`):
  `use_apostrophe = !normalized && public_apostrophe` (core:src/script/descriptor.cpp:267, 530-536).
- Keys are always public; private material is printed only by `ToPrivateString`
  (core:src/script/descriptor.cpp:210-221).

Descriptors Core generates (core:src/wallet/walletutil.cpp:35-85):

- The forms are `pkh(<root xpub>/44h/<c>h/0h/<0|1>/*)`, `sh(wpkh(…/49h/…))`, `wpkh(…/84h/…)` and `tr(…/86h/…)`.
- `<c>` is 1 on test chains and 0 on main.
- There is no origin bracket: the key is the depth-0 root xpub with the full path written after it.
- The `h` markers are preserved, so the stored string uses `h`.

Load (core:src/wallet/walletutil.h:111-129):

- `Parse(descriptor_str, keys, error, true)` requires a valid checksum (core:src/script/descriptor.h:215-221).
- A parse failure throws `Invalid descriptor: ...`. A multipath result throws `Can't load a multipath descriptor
  from databases`.
- Either case gives `UNKNOWN_DESCRIPTOR`, with the log text `Error: Unrecognized descriptor found in wallet %s. ...`
  (core:src/wallet/walletdb.cpp:772-782).
- `LoadWallet` returns at once on that result, before reading `active*spk` (core:src/wallet/walletdb.cpp:1163-1166).
- The constructor forces `range_start=0` and `range_end=1` for a non-ranged descriptor, whatever is stored
  (core:src/wallet/walletutil.h:132-138).

The id is computed from the COMPAT form:

```
uint256 CompatDescriptorHash(const Descriptor& desc)
{
    std::string desc_str = desc.ToString(/*compat_format=*/true);
    uint256 id;
    CSHA256().Write((unsigned char*)desc_str.data(), desc_str.size()).Finalize(id.begin());
```
(core:src/script/descriptor.cpp:3025-3029)

- The hash is a **single** SHA-256 of the COMPAT string, checksum included. The checksum is computed over that
  COMPAT string (core:src/script/descriptor.cpp:998-1002).
- COMPAT always uses `'` for BIP32 paths (core:src/script/descriptor.cpp:258-261), except for keys inside
  Miniscript expressions. Those use the PUBLIC form "for backwards compatibility"
  (core:src/script/descriptor.cpp:1693-1698; core:src/script/descriptor.h:247-253).
- The key stores the 32 digest bytes in output order. Log lines print the reversed hex
  (core:src/uint256.cpp:11-17; core:src/wallet/wallet.cpp:3758).
- The id is computed only when a descriptor manager is created from a descriptor
  (core:src/wallet/scriptpubkeyman.h:324-330).
- On load the id is the record key (core:src/wallet/walletdb.cpp:770-771), passed unchanged to the manager
  (core:src/wallet/walletdb.cpp:909; core:src/wallet/scriptpubkeyman.cpp:849-855). Nothing on the load path
  recomputes or compares it.
- `importdescriptors` of an equivalent descriptor matches the existing manager by canonical (`h`) string, not by id
  (core:src/wallet/scriptpubkeyman.cpp:1528-1533; core:src/wallet/walletutil.cpp:100-113;
  core:src/wallet/wallet.cpp:3828-3834).
- Core's own test records that Miniscript ids diverged in 31.0/31.1, which then fail to load such wallets with
  `Wallet corrupted` (core:test/functional/wallet_backwards_compatibility.py:369-376).

Writers of `walletdescriptor` (`WriteDescriptor`):

| Caller | Location |
|---|---|
| creation | core:src/wallet/scriptpubkeyman.cpp:881 |
| new address | core:src/wallet/scriptpubkeyman.cpp:967 |
| `ReturnDestination` | core:src/wallet/scriptpubkeyman.cpp:1048 |
| import | core:src/wallet/scriptpubkeyman.cpp:1535-1541 via core:src/wallet/wallet.cpp:3868 |
| every keypool top-up | core:src/wallet/scriptpubkeyman.cpp:1162 |

The top-up write is **unconditional**:

```
    SetRangeEnd(new_range_end);
    batch.WriteDescriptor(GetID(), m_wallet_descriptor);
```
(core:src/wallet/scriptpubkeyman.cpp:1161-1162)

New descriptors also get `unused(KEY)` (`addhdkey`, core:doc/release-notes.md:315-319). That type has no scripts
(core:src/script/descriptor.cpp:1825-1838).

| Id | Requirement | Verified by |
|---|---|---|
| **WF-051** | Write the value with exactly the field order above. The string MUST be byte-identical to Core's `ToString()` for that descriptor: PUBLIC form, each key's parsed marker, public keys only, checksum. Otherwise Core rewrites the record on its next top-up | probe:desc-id, roundtrip |
| **WF-052** | A new descriptor's id MUST be `SHA256(ToString(compat))`, with Core's Miniscript quirk | probe:desc-id |
| **WF-053** | On load, use the stored id as the descriptor's identity. MUST NOT recompute and rewrite it, and MUST NOT move records to a new id. A mismatch with the recomputed id SHOULD be logged as a warning only | probe:desc-id |
| **WF-054** | Parse with a mandatory checksum. A parse failure or a multipath string refuses the wallet (UNKNOWN_DESCRIPTOR semantics). Our parser MUST accept every descriptor type 32.1 parses, `unused()` included | probe:unused-desc, `wallet_descriptor.py` |
| **WF-055** | For a non-ranged descriptor, write `range_start=0` and `range_end=1` | roundtrip |

### 4.3 `walletdescriptorcache` and `walletdescriptorlhcache`

| Record | Key | Value | Writer |
|---|---|---|---|
| parent | `str("walletdescriptorcache")` `u256 id` `u32 key_exp_index` | `xpub74` | walletdb.cpp:256-261 |
| derived | `str("walletdescriptorcache")` `u256 id` `u32 key_exp_index` `u32 der_index` | `xpub74` | walletdb.cpp:249-254 |
| last hardened | `str("walletdescriptorlhcache")` `u256 id` `u32 key_exp_index` | `xpub74` | walletdb.cpp:263-268 |

What each kind holds is set in `BIP32PubkeyProvider::GetPubKey` (core:src/script/descriptor.cpp:513-525):

```
            // Only cache parent if there is any unhardened derivation
            if (m_derive != DeriveType::HARDENED_RANGED) {
                write_cache->CacheParentExtPubKey(m_expr_index, parent_extkey);
                // Cache last hardened xpub if we have it
                if (last_hardened_extkey.pubkey.IsValid()) {
                    write_cache->CacheLastHardenedExtPubKey(m_expr_index, last_hardened_extkey);
                }
            } else if (info.path.size() > 0) {
                write_cache->CacheDerivedExtPubKey(m_expr_index, pos, final_extkey);
            }
```

- **Parent**: the xpub at the end of the fixed path, i.e. the parent of the ranged index. It is written for every
  BIP32 key that is not hardened-ranged.
- **Last hardened**: the xpub after the last hardened step of the fixed path. It is written only when the key was
  derived from private data (core:src/script/descriptor.cpp:445-455, 490-501).
- **Derived**: one record per index, only for hardened-ranged keys (`/*h`). `der_index` is the plain position.
- `key_exp_index` is the key expression's position in the descriptor.
- Constant pubkeys have no cache records.

Reading (core:src/script/descriptor.cpp:477-485): with a cache, the derived entry comes first, then the parent
entry. A hardened-ranged key without its derived entry cannot be expanded.

Loading:

- The derived and parent forms are told apart by whether 4 more key bytes follow
  (core:src/wallet/walletdb.cpp:799-804).
- The value is read as a `vec<u8>` and decoded as 74 bytes (core:src/wallet/walletdb.cpp:806-809). A stored vector
  shorter than 74 bytes is decoded past its end.
- An xpub whose pubkey fails full validation decodes to an invalid key (core:src/pubkey.cpp:394-401).
- After loading, `Load()` expands every index in `[range_start, range_end)` from the cache alone. Two failures
  become `CORRUPT` through core:src/wallet/walletdb.cpp:908-913:
  - `Error: Unable to expand wallet descriptor from cache` (core:src/wallet/scriptpubkeyman.cpp:1496-1505);
  - a script repeated at two indices: `Error: Already loaded script at index %d as being at index %d`
    (core:src/wallet/scriptpubkeyman.cpp:1508-1511).

When Core writes cache records:

- at creation and on every top-up, only for new items (`MergeAndDiff`;
  core:src/wallet/scriptpubkeyman.cpp:1129-1158);
- at import (core:src/wallet/wallet.cpp:3840-3846);
- in the last-hardened upgrade (core:src/wallet/scriptpubkeyman.cpp:1588-1615). That upgrade runs at load and
  after unlock, when flag bit 2 is clear and the wallet is unlocked (core:src/wallet/wallet.cpp:552-563, 638;
  core:src/wallet/walletdb.cpp:1204-1208).

| Id | Requirement | Verified by |
|---|---|---|
| **WF-056** | Every value MUST be exactly 74 bytes, encoded as above, with a fully valid pubkey | roundtrip |
| **WF-057** | For each descriptor, the cache MUST let every index in `[range_start, range_end)` expand without private keys. Our reader MUST perform the same expansion check and refuse on failure | probe:create-default, roundtrip |
| **WF-058** | Whenever private keys are available, write the last-hardened entries and set flag bit 2 | probe:lh-upgrade |

### 4.4 `walletdescriptorkey` and `walletdescriptorckey`

| Record | Key | Value |
|---|---|---|
| walletdescriptorkey | `str(type)` `u256 id` `pubkey` | `vec<u8> DER privkey` `u256 SHA256d(pubkey bytes ‖ DER bytes)` |
| walletdescriptorckey | `str(type)` `u256 id` `pubkey` | `vec<u8> ciphertext` (no checksum) |

```
    const auto keypair_hash = Hash(pubkey, privkey);

    return WriteIC(std::make_pair(DBKeys::WALLETDESCRIPTORKEY, std::make_pair(desc_id, pubkey)), std::make_pair(privkey, keypair_hash), false);
```
(core:src/wallet/walletdb.cpp:230-232)

- `Hash(a, b)` is double SHA-256 over the raw bytes of `a` followed by those of `b`, with no length prefixes
  (core:src/hash.h:89-95; core:src/span.h:111). The pubkey bytes are the 33 or 65 key bytes
  (core:src/pubkey.h:119-121).
- Compressed DER is `30 81 D3 02 01 01 04 20`, the 32-byte secret, a fixed 141-byte middle, then the 33-byte
  pubkey (core:src/key.cpp:105-130).
- Both records are written with `overwrite=false`, so an existing key fails the write. Writing a ckey erases the
  plain key (core:src/wallet/walletdb.cpp:232, 235-242).

Load (core:src/wallet/walletdb.cpp:840-905):

- The plain key needs a valid pubkey, a hash (a missing hash is an exception, so `CORRUPT`), a matching hash, and a
  DER import that succeeds. Each failure has its own `CORRUPT` string (854, 869, 875).
- `CKey::Load(..., fSkipCheck=true)` does **not** check that the private key matches the stored pubkey
  (core:src/wallet/walletdb.cpp:873; core:src/key.cpp:280-292).
- The encrypted key needs a valid pubkey (896). It is not decrypted at load.
- Plain and encrypted keys in the same descriptor fail with `Wallet contains both unencrypted and encrypted keys`
  (core:src/wallet/scriptpubkeyman.cpp:857-859), and the load is `CORRUPT`
  (test core:test/functional/wallet_descriptor.py:274-291). The records count, not the keys read from them: a key
  record that WF-040 refuses still makes the pair, as that test's encrypted key has an unencrypted key's value, which
  Core reads and we refuse (core:src/wallet/walletdb.cpp:899-902).
- Core creates one key record per descriptor id. The default wallet therefore holds the same master key 8 times
  (core:src/wallet/scriptpubkeyman.cpp:877-880; core:src/wallet/wallet.cpp:3650-3658).

| Id | Requirement | Verified by |
|---|---|---|
| **WF-059** | Write these layouts exactly | roundtrip, `wallet_descriptor.py` |
| **WF-060** | Our reader MUST also check that each plain private key derives the stored pubkey (stricter than Core), and refuse on mismatch | roundtrip with a tampered copy |

### 4.5 `activeexternalspk` and `activeinternalspk`

| Key | Value |
|---|---|
| `str(type)` `u8 OutputType` (0 LEGACY, 1 P2SH_SEGWIT, 2 BECH32, 3 BECH32M; core:src/outputtype.h:18-24) | `u256 id` |

Written at core:src/wallet/walletdb.cpp:215-219, from core:src/wallet/wallet.cpp:3744-3750. Erased at
core:src/wallet/walletdb.cpp:221-225, from core:src/wallet/wallet.cpp:3772-3784.

Load (core:src/wallet/walletdb.cpp:1090-1117):

- A repeated `(type, internal)` pair fails with `Multiple ScriptpubKeyMans specified for a single type`, giving
  `CORRUPT`.
- An id with no descriptor makes `m_spk_managers.at(id)` throw (core:src/wallet/wallet.cpp:3761). The exception is
  not a `runtime_error`, so `catch (...)` gives `CORRUPT` with no log line (core:src/wallet/walletdb.cpp:1186-1189).
- The type byte is cast without range checking.
- `LoadActiveScriptPubKeyMan` runs `Assert(IsWalletFlagSet(WALLET_FLAG_DESCRIPTORS))`, which **aborts the process**
  when the flag is missing (core:src/wallet/wallet.cpp:3756; core:src/util/check.h:115-116).

**WF-061** We MUST write one record per active `(type, internal)`, each pointing at an existing descriptor. Our
reader MUST refuse type bytes above 3 (stricter than Core) and ids that do not exist. Verified by: roundtrip,
probe:create-default.

### 4.6 `tx`

| Part | Layout |
|---|---|
| Key | `str("tx")` `u256 txid` |
| Value | see the field table below |

```
s << TX_WITH_WITNESS(GetTx()) << serializedHash << dummy_vector1 << serializedIndex << dummy_vector2 << string_values << msgs_reqs << dummy_int << nTimeReceived << dummy_bool << dummy_bool;
```
(core:src/wallet/transaction.h:303)

| # | Field | Encoding | Written value |
|---|---|---|---|
| 1 | canonical tx | CTransaction with witness | the canonical witness variant |
| 2 | serializedHash | `u256` | see the state table |
| 3 | dummy_vector1 (was vMerkleBranch) | `vec<u256>` | empty, `00` |
| 4 | serializedIndex | `i32` | see the state table |
| 5 | dummy_vector2 (was vtxPrev) | `vec<CMerkleTx>` | empty, `00` |
| 6 | string_values | `map<str,str>` | below |
| 7 | msgs_reqs | `vec<pair<str,str>>` | `("Message", m)`… then `("PaymentRequest", r)`… |
| 8 | dummy_int (was fTimeReceivedIsTxTime) | `u32` | 0 |
| 9 | nTimeReceived | `u32` | |
| 10 | dummy_bool (was fFromMe) | `bool` | 0 |
| 11 | dummy_bool (was fSpent) | `bool` | 0 |

(core:src/wallet/transaction.h:275-304)

`string_values` (core:src/wallet/transaction.h:277-286) always contains `"fromaccount"=""`. It also contains:

- `"n"`: decimal `nOrderPos`, if not -1;
- `"timesmart"`: decimal `nTimeSmart`, if non-zero;
- when set: `"from"`, `"message"`, `"comment"`, `"to"`, `"replaces_txid"`, `"replaced_by_txid"`.

It is a `std::map`, so the keys are serialized in sorted order.

On read (core:src/wallet/transaction.h:307-349):

- `fromaccount` and `spent` are erased.
- The known keys are parsed.
- **Any other key throws `Unexpected value in CWalletTx strings value map`.**
- A `msgs_reqs` type other than `Message` or `PaymentRequest` throws `Unknown type in CWalletTx messages and
  requests vector`.
- Both become `CORRUPT` with `Error: Corrupt tx record found: <what>` (core:src/wallet/walletdb.cpp:1045-1048).

State encoding (core:src/wallet/transaction.h:87-125):

| State | serializedHash | serializedIndex |
|---|---|---|
| Confirmed | block hash | position in block (≥ 0) |
| InMempool | `uint256::ZERO` | 0 |
| Inactive, not abandoned | ZERO | 0 |
| Inactive, abandoned | `uint256::ONE` = `01` + 31 × `00` (core:src/uint256.h:40, core:src/uint256.cpp:35) | -1 |
| BlockConflicted | conflicting block hash | -1 |
| Unrecognized (any other pair) | as stored | as stored |

- Mempool membership is not persisted: InMempool and plain Inactive serialize identically.
- Heights are not stored; Confirmed and BlockConflicted load with height -1 (core:src/wallet/transaction.h:94, 96).
- An Unrecognized pair is kept and round-trips (core:src/wallet/transaction.h:66-79, 109, 121).

Load (core:src/wallet/walletdb.cpp:1019-1088):

- The tx is decoded together with its witness variants (§4.7).
- A key txid that differs from the decoded tx's txid has two outcomes, depending on the variants:
  - **No `wtxvariant` record under the key's txid**: `NEED_RESCAN`, not refusal (core:src/wallet/walletdb.cpp:1033-1035).
  - **At least one variant there**: `CORRUPT`. Variants are read by the key's txid
    (core:src/wallet/walletdb.cpp:1032, 992-994). The constructor then throws `variant txid does not match wallet
    txid` (core:src/wallet/transaction.h:248-253), and `Error: Corrupt tx record found: ...` catches it
    (core:src/wallet/walletdb.cpp:1045-1047).

  Core 32.1 writes at least one variant for every tx, the canonical one included (core:src/wallet/walletdb.cpp:99-107;
  probe:create-default, `conformance/probes/STATUS.md`). So for a file Core 32.1 wrote, a key/txid mismatch is
  `CORRUPT`. `NEED_RESCAN` remains only for a `tx` record that has no variants, such as one written by an older release.
- A transaction already present gives `Error: Corrupt transaction found. ...`, i.e. `CORRUPT`
  (core:src/wallet/walletdb.cpp:1041-1044; core:src/wallet/wallet.cpp:1203-1209).
- With a chain, `updateState` turns Confirmed or BlockConflicted into Inactive when the block is not in the active
  chain, in memory (core:src/wallet/transaction.cpp:30-53).
- After all txs are loaded, every inactive coinbase is abandoned, which writes (core:src/wallet/walletdb.cpp:1079-1085;
  core:src/wallet/wallet.cpp:1342-1366, 1402-1424). The abandon recurses to every wallet tx that spends it
  (core:src/wallet/wallet.cpp:1367, 1419-1430). This happens inside `LoadTxRecords`, before the `LOAD_OK` gate
  (core:src/wallet/walletdb.cpp:1193).
  - "Inactive" depends on the opener. With a chain, `LoadToWallet` runs `updateState`
    (core:src/wallet/wallet.cpp:1212-1213), so a stored Confirmed coinbase whose block that node lacks, or has
    outside its active chain, becomes Inactive and is abandoned. A node still syncing below that block is such a node.
  - Without a chain, as in `bitcoin-wallet info`, `updateState` is skipped, so only coinbases already stored as
    Inactive and not abandoned are abandoned.
- Any tx with `nOrderPos == -1`, i.e. no `"n"`, sets `any_unordered` (core:src/wallet/walletdb.cpp:1037-1039).
  `ReorderTransactions` then runs (core:src/wallet/walletdb.cpp:1199-1200; core:src/wallet/wallet.cpp:925-980):
  - unordered txs are numbered in `nTimeReceived` order, and each is written;
  - an ordered tx is rewritten only when it has to shift past an inserted position;
  - `orderposnext` is written.

| Id | Requirement | Verified by |
|---|---|---|
| **WF-062** | Write the value byte-identically to Core: field order, the legacy dummies, and the sorted `map`. Every tx we write MUST carry `"n"`, and `nTimeSmart` whenever it is non-zero | probe:tx-encoding, roundtrip |
| **WF-063** | Our reader MUST refuse unknown `string_values` keys and unknown `msgs_reqs` types (as Core does). It MUST refuse a key/txid mismatch: as Core does when a variant exists, and stricter than Core's rescan when none does | roundtrip with a tampered copy |
| **WF-064** | Preserve Unrecognized states byte for byte | roundtrip |
| **WF-065** | We MUST NOT leave a coinbase stored as Inactive and not abandoned in the file; Core would rewrite it as abandoned. This does not prevent W8 for a stored Confirmed coinbase: whether Core abandons that depends on the opener's chain (§7.3 W8) | `wallet_reorgsrestore.py`, probe:load-writes |

### 4.7 `wtxvariant` (new in the 32.x series)

| Key | Value |
|---|---|
| `str("wtxvariant")` `u256 txid` `u256 wtxid` | CTransaction with witness |

(core:src/wallet/walletdb.cpp:116-119)

- `WriteFullTx` writes one variant record for **every** known witness variant, the canonical one included, and then
  the `tx` record (core:src/wallet/walletdb.cpp:99-107).
- `CWalletTx::Update` writes newly seen variants (core:src/wallet/transaction.cpp:62-68).
- `EraseTx` erases every variant by prefix (core:src/wallet/walletdb.cpp:109-114).

Load (core:src/wallet/walletdb.cpp:988-1017):

- Each variant must have the txid of its key, else `Corrupted witness variant, tx hash differs`.
- Each must be unique, else `Duplicate witness variant`.
- Each must match the tx record's txid, else `variant txid does not match wallet txid`
  (core:src/wallet/transaction.h:253).
- All of these are `CORRUPT`. Variants with no `tx` record are never read.
- The canonical variant is the confirmed one (core:src/wallet/transaction.cpp:69-75). Otherwise it is the result of
  `RecomputeCanonical`. Recomputing it can rewrite the `tx` record (core:src/wallet/transaction.cpp:80-91).

```
    m_canonical_wtxid = std::ranges::min_element(m_txs, std::less{}, [](const auto& entry) {
                            return std::make_pair(!entry.second->HasWitness(), GetTransactionWeight(*entry.second));
                        })->first;
```
(core:src/wallet/transaction.cpp:105-107)

How the canonical variant is chosen:

- `m_txs` is a `std::map<Wtxid, CTransactionRef>` (core:src/wallet/transaction.h:423).
- The key is `(!HasWitness, weight)`. A variant with a witness wins; among those, the least weight wins.
- `min_element` returns the first minimal element in iteration order. A tie therefore goes to the variant with the
  **lowest wtxid**.
- `Wtxid` comparison is the defaulted `<=>` (core:src/primitives/transaction_identifier.h:35). For the wrapped
  `uint256` that is lexicographic over the 32 bytes in memory order (core:src/uint256.h:64-68). This is the reverse
  of the hex shown by RPCs (core:src/uint256.cpp:11-17).
- A taproot key-path re-sign with the same sighash type does not change the weight: a key-path signature is 64 bytes, or 65 with an explicit sighash byte
  (core:src/script/interpreter.cpp:1736). Such variants tie, and the lowest wtxid decides.
- `gettransaction` and related RPCs expose the variants as `alternate_wtxids` (core:doc/release-notes.md:226-229).

**WF-066** We MUST read and write `wtxvariant` records as Core does, including one record for the canonical
variant. We MUST pick the canonical variant by Core's rule: the confirmed variant if any; otherwise the minimum of
`(!HasWitness, weight)`, with ties going to the lowest wtxid in memory byte order. Verified by: probe:tx-encoding,
with a taproot key-path re-sign pair.

### 4.8 `name`, `purpose`, `destdata`

| Type | Key | Value |
|---|---|---|
| name | `str("name")` `str(address)` | `str(label)` (core:src/wallet/walletdb.cpp:77-80) |
| purpose | `str("purpose")` `str(address)` | `str("receive"\|"send"\|"refund")` (core:src/wallet/walletdb.cpp:89-92; core:src/wallet/wallet.h:280-296) |
| destdata `used` | `str("destdata")` `str(address)` `str("used")` | `str("1")` (core:src/wallet/walletdb.cpp:1257-1261) |
| destdata `rr<id>` | `str("destdata")` `str(address)` `str("rr" + decimal id)` | `str(serialized RecentRequestEntry)` (core:src/wallet/walletdb.cpp:1263-1266) |

- `address` is `EncodeDestination(dest)` (core:src/wallet/wallet.cpp:2538, core:src/wallet/walletdb.cpp:1259, 1265).
- On load, an unknown purpose logs `Warning: nonstandard purpose string ...` and is kept as unset
  (core:src/wallet/walletdb.cpp:950-955).
- In `destdata`, `used` matches by exact key, and any key starting with `rr` is a receive request. Other keys are
  ignored but stay in the file (core:src/wallet/walletdb.cpp:960-983).
- The value of `used` is not interpreted. Old wallets stored `"p"` (core:src/wallet/walletdb.cpp:969-974).
- Nothing in the address book raises a load error.

The `rr` value is written by Bitcoin-Qt (core:src/qt/recentrequeststablemodel.cpp:172-184). Its fields, in order,
are:

1. `i32 nVersion` (1);
2. `i64 id`;
3. `u32` date as seconds;
4. `SendCoinsRecipient`, which is itself:
   - `i32 nVersion`;
   - `str address`, `str label`;
   - `i64 amount`;
   - `str message`, `str sPaymentRequest`, `str authenticatedMerchant`.

(core:src/qt/recentrequeststablemodel.h:23-34; core:src/qt/sendcoinsrecipient.h:43-58)

- An empty value means erase (core:src/wallet/interfaces.cpp:232-234).
- Erasing a non-wallet address deletes the whole `destdata` prefix for it, then `purpose`, then `name`
  (core:src/wallet/wallet.cpp:2575-2600, core:src/wallet/walletdb.cpp:1273-1278).
- `used` is written when `avoid_reuse` is on and a wallet output is spent (core:src/wallet/wallet.cpp:1086-1096,
  1046-1060).

**WF-067** Address strings in keys MUST be exactly `EncodeDestination` output. We MUST preserve `rr*` records and
unknown `destdata` keys byte for byte, and SHOULD decode `rr*` with the layout above.
Verified by: probe:destdata, `wallet_avoidreuse.py`.

### 4.9 `lockedutxo`, `orderposnext`, `flags`, `version`, `bestblock*`

| Type | Key | Value | Notes |
|---|---|---|---|
| lockedutxo | `str` `u256 txid` `u32 n` | `u8 '1'` (`31`) | the value is ignored at load (core:src/wallet/walletdb.cpp:292-300, 1052-1061) |
| orderposnext | `str` | `i64` | read failure ⇒ `NONCRITICAL_ERROR` (core:src/wallet/walletdb.cpp:1063-1075); written by `IncOrderPosNext` (core:src/wallet/wallet.cpp:982-992) |
| flags | `str` | `u64` | §6 |
| version | `str` | `i32` CLIENT_VERSION = 320100 (`64 e2 04 00`) | core:src/clientversion.h:26-29, core:CMakeLists.txt:30-32 |
| bestblock | `str` | CBlockLocator, always **empty** (`80 11 01 00 00`) | core:src/wallet/walletdb.cpp:189 |
| bestblock_nomerkle | `str` | CBlockLocator of the last processed block | core:src/wallet/walletdb.cpp:190 |

- `ReadBestBlock` prefers a non-empty `bestblock` and otherwise reads `bestblock_nomerkle`
  (core:src/wallet/walletdb.cpp:193-197).
- Locator entries run from the tip back, ending at genesis. The step doubles only once `have.size() > 10`, and that
  test runs after the next height has already been computed (core:src/chain.cpp:33-40). So the first **eleven**
  steps are 1, giving twelve consecutive heights, and then the steps are 2, 4, 8 and so on.
  - Example: at height 106 the entries are 106-95, then 93, 89, 81, 65, 33 and 0, which is 18 hashes. This matches
    the measured count (probe:locator, `conformance/probes/STATUS.md`).
- The cross-chain check uses the last entry (core:src/wallet/wallet.cpp:3246).

**WF-068** We MUST write `bestblock` as the empty locator and `bestblock_nomerkle` with `LocatorEntries` exactly,
and MUST write `orderposnext` greater than every stored `n`. Verified by: probe:locator, roundtrip.

---

## 5. Encryption

`mkey`:

| Part | Layout |
|---|---|
| Key | `str("mkey")` `u32 nID` |
| Value | `vec<u8> vchCryptedKey`, `vec<u8> vchSalt`, `u32 nDerivationMethod`, `u32 nDeriveIterations`, `vec<u8> vchOtherDerivationParameters` |

```
READWRITE(obj.vchCryptedKey, obj.vchSalt, obj.nDerivationMethod, obj.nDeriveIterations, obj.vchOtherDerivationParameters);
```
(core:src/wallet/crypter.h:50-53)

- Written with overwrite at core:src/wallet/walletdb.cpp:169-172.
- `nID` comes from `++nMasterKeyMaxID`, which starts at 0 (core:src/wallet/wallet.h:477;
  core:src/wallet/wallet.cpp:875, 882).
- The salt is 8 random bytes (core:src/wallet/crypter.h:15; core:src/wallet/wallet.cpp:865-866).
- The method is 0 (core:src/wallet/crypter.h:58).
- The other-parameters vector is empty, encoded `00` (core:src/wallet/crypter.h:59).
- The master key is 32 random bytes (core:src/wallet/wallet.cpp:860-861), so its ciphertext is 48 bytes (padding
  below).
- On load, a duplicate id fails with `Error reading wallet database: duplicate CMasterKey id %u`, giving `CORRUPT`
  (core:src/wallet/walletdb.cpp:412-417, 1119-1132).

KDF, `BytesToKeySHA512AES` (core:src/wallet/crypter.cpp:15-39):

```
di.Write(UCharCast(key_data.data()), key_data.size());
di.Write(salt.data(), salt.size());
di.Finalize(buf);

for (unsigned int i = 0; i != count - 1; ++i)
    di.Reset().Write(buf, sizeof(buf)).Finalize(buf);

memcpy(key, buf, WALLET_CRYPTO_KEY_SIZE);
memcpy(iv, buf + WALLET_CRYPTO_KEY_SIZE, WALLET_CRYPTO_IV_SIZE);
```

- D₀ = SHA512(passphrase bytes ‖ salt) and Dᵢ = SHA512(Dᵢ₋₁), for `count` rounds in total.
- The key is the first 32 bytes of the final digest and the IV the next 16.
- The passphrase is used as its full byte string, including any NUL (core:src/wallet/crypter.cpp:28).
- `SetKeyFromPassphrase` refuses `rounds == 0` or a salt that is not 8 bytes (core:src/wallet/crypter.cpp:43-45).

Iteration count (core:src/wallet/wallet.cpp:567-611):

- Core measures two runs aiming at 100 ms, averages the counts with weights, and never goes below 25000
  (core:src/wallet/crypter.h:48).
- Under a mocked clock (elapsed ≤ 0) the count is exactly 25000 (core:src/wallet/wallet.cpp:582-586).

Cipher:

- AES-256-CBC with padding on (core:src/wallet/crypter.cpp:85, 102). Encryption pads `size % 16` and adds a full
  block when the size is already a multiple of 16 (core:src/crypto/aes.cpp:51, 70-80), so 32 bytes become 48.
- Decryption checks the padding and fails on bad padding (core:src/crypto/aes.cpp:106-121).
- Per-key secrets:
  - plaintext: the 32 raw secret bytes;
  - key: the master key;
  - IV: the first 16 bytes of `uint256 Hash(pubkey bytes)` (SHA256d) in memory order.

  (core:src/wallet/scriptpubkeyman.cpp:1017-1021, 1213-1218; core:src/wallet/crypter.cpp:111-127;
  core:src/pubkey.h:172-175)
- `DecryptKey` requires a 32-byte plaintext and `VerifyPubKey` (core:src/wallet/crypter.cpp:133-145).

Unlock (core:src/wallet/wallet.cpp:626-645, 3438-3451; core:src/wallet/scriptpubkeyman.cpp:978-1008):

1. Try each `mkey`.
2. A successful decryption must then pass `CheckDecryptionKey` in every descriptor manager.
3. That check fails when any plain key exists in the manager. It decrypts all encrypted keys the first time and
   one key afterwards.
4. A mix of keys that decrypt and keys that fail throws `Error unlocking wallet: some keys decrypt but not all.
   Your wallet file may be corrupt.`
5. A successful unlock runs the last-hardened upgrade (core:src/wallet/wallet.cpp:638).

`encryptwallet` (core:src/wallet/wallet.cpp:850-923):

1. In one transaction: write `mkey`, then make every manager encrypt its keys. Each key becomes a
   `walletdescriptorckey`, and the plain key is erased (core:src/wallet/scriptpubkeyman.cpp:1010-1031).
2. Unlock.
3. `SetupWalletGeneration()`. This generates a **new seed and a new set of 8 active descriptors**, unless the wallet
   is blank or has private keys disabled (core:src/wallet/wallet.cpp:3726-3736, 3650-3674). The old descriptors
   stay, inactive. When this fails, for example on a full disk, our process does step 4 and ends
   (WF-179).
4. Lock, then `VACUUM`, with SQLite's temporary data in memory (WF-031). The journal can keep pre-encryption pages after this; we close and reopen (WF-178).

`walletpassphrasechange` re-encrypts the master key with a newly calibrated count and **keeps the same salt**
(it copies the record: core:src/wallet/wallet.cpp:570, 647-677).

Consistency checks at load:

- per descriptor: not both plain and encrypted keys (§4.4);
- a duplicate `mkey` id is an error;
- with private keys disabled, `mkey` records but no encrypted keys: the `mkey` records are erased
  (core:src/wallet/walletdb.cpp:1214-1224).

There is no load-time check that encrypted keys have an `mkey`, or that an `mkey` wallet has no plain keys in a
**different** descriptor. Such a wallet loads, then never unlocks (step 3 above).

| Id | Requirement | Verified by |
|---|---|---|
| **WF-100** | Implement the KDF, the cipher, the padding and the IV exactly as above. Use an 8-byte random salt, at least 25000 rounds, and an empty `vchOtherDerivationParameters` | probe:encryption, `wallet_encryption.py` |
| **WF-101** | Our reader MUST refuse inconsistent encryption state: encrypted keys without `mkey`; `mkey` together with plain keys anywhere (unless private keys are disabled and there are no encrypted keys, which Core cleans up); plain and encrypted in one descriptor; unknown `nDerivationMethod` | roundtrip with tampered copies |
| **WF-102** | Our `encryptwallet` MUST reproduce Core's record outcome: one `mkey` with id 1; every key moved to `walletdescriptorckey` in one transaction; new active descriptors from a fresh seed; old ones kept; then `VACUUM` | probe:encryption |
| **WF-103** | Our `walletpassphrasechange` MUST keep the salt and re-encrypt the same master key | probe:encryption |

---

## 6. Flags and versions

Flags (core:src/wallet/walletutil.h:15-57; names at core:src/wallet/wallet.h:162-170):

| Bit | Name | Mandatory (bit ≥ 32) |
|---|---|---|
| 0 | `avoid_reuse` | no; the only flag a user can change later (core:src/wallet/wallet.h:159-160) |
| 1 | `key_origin_metadata` | no (legacy-era) |
| 2 | `last_hardened_xpub_cached` | no |
| 32 | `disable_private_keys` | yes |
| 33 | `blank` | yes |
| 34 | `descriptor_wallet` | yes |
| 35 | `external_signer` | yes |

- Refusal rule: `if (((flags & KNOWN_WALLET_FLAGS) >> 32) ^ (flags >> 32))`. An unknown bit in 32-63 refuses;
  unknown bits 0-31 are kept (core:src/wallet/wallet.cpp:1808-1818; KNOWN at core:src/wallet/wallet.h:150-157).
- The log line is `Error reading wallet database: Unknown non-tolerable wallet flags found`, the result `TOO_NEW`
  (core:src/wallet/walletdb.cpp:451-454). The user sees `Error loading %s: Wallet requires newer version of
  Bitcoin Core` (core:src/wallet/wallet.cpp:2416-2454).
- A `flags` record without bit 34 gives `LEGACY_WALLET` (core:src/wallet/walletdb.cpp:456-460).
- **With no `flags` record at all**, loading continues down the legacy path (core:src/wallet/walletdb.cpp:449-462,
  556-560). The first `active*spk` record then aborts the process through `Assert` (§4.5).
- External signer: bit 35 without compiled support gives `EXTERNAL_SIGNER_SUPPORT_REQUIRED`
  (core:src/wallet/walletdb.cpp:1151-1156). With support, managers are of the external-signer kind
  (core:src/wallet/wallet.cpp:3628-3632).
- Core creates wallets with `| WALLET_FLAG_LAST_HARDENED_XPUB_CACHED` (core:src/wallet/wallet.cpp:3157). The first
  descriptor generation clears `blank` (core:src/wallet/scriptpubkeyman.cpp:893).
- `bitcoin-wallet create` does **not** add bit 2 (core:src/wallet/wallettool.cpp:28-39, 120-124).

Versions:

- `version` is read only to log it and to word the unknown-descriptor message (core:src/wallet/walletdb.cpp:1141-1144,
  777-778). It never causes refusal.
- After a load with no error it is rewritten whenever it is absent or differs from 320100
  (core:src/wallet/walletdb.cpp:1196-1197).
- `minversion` is never read or written (§4.1).
- There is no `upgradewallet` code in 32.1's wallet sources; a search of `core:src/wallet/` for it returns nothing.
  Unverified as a negative claim: U-9.

| Id | Requirement | Verified by |
|---|---|---|
| **WF-120** | Every wallet we write MUST have a `flags` record with bits 34 and 2 set, and MUST NOT set an unknown bit. Unknown bits 0-31 found in a file MUST be preserved when we rewrite `flags` | probe:flags |
| **WF-121** | Refuse a wallet with an unknown bit in 32-63, without `flags`, or without bit 34 | probe:flags |
| **WF-122** | After a load with no error, write `version = 320100`, the emulated Core release (mirrors walletdb.cpp:1196-1197) | probe:load-writes |

---

## 7. Load sequence, errors, and what Core writes

### 7.1 Order

1. `GetWalletPath`, then `MakeDatabase` (format detection reads the file through a second fd), then `Open`
   (2.1), then `Verify` if requested (core:src/wallet/wallet.cpp:2996-3005; core:src/wallet/walletdb.cpp:1329-1403).
2. `LoadExisting` (core:src/wallet/wallet.cpp:3188-3229), which runs `PopulateWalletFromDB`, which runs
   `WalletBatch::LoadWallet` (core:src/wallet/walletdb.cpp:1134-1226). Its steps in order:
   1. `version`;
   2. `flags`;
   3. the external-signer check;
   4. the legacy-record check;
   5. descriptors, each with its cache, lhcache, keys and ckeys, then `Load()`;
   6. an early return on `UNKNOWN_DESCRIPTOR`;
   7. `name`, `purpose`, `destdata`;
   8. `active*spk`;
   9. `mkey`;
   10. `tx` with its variants, then `lockedutxo` and `orderposnext`;
   11. coinbase abandonment;
   12. **if and only if the result is `LOAD_OK`**: the `version` write, the reorder, the last-hardened upgrade,
       and the cleanup of extraneous `mkey` records.
3. A warning when private keys appear in an active manager of a disabled-private-keys wallet
   (core:src/wallet/wallet.cpp:3206-3213).
4. `TopUpKeyPool()` over the active managers, sized to `-keypool` (default 1000, minimum 1)
   (core:src/wallet/wallet.cpp:3126, 3219, 2630-2637; core:src/wallet/scriptpubkeyman.h:64).
5. `AttachChain` (core:src/wallet/wallet.cpp:3232-3350):
   1. the cross-chain check;
   2. register for notifications;
   3. rescan from `findLocatorFork(stored locator)`, or from 0 on `NEED_RESCAN`;
   4. skip blocks before the birth time;
   5. prune and assumeutxo refusals;
   6. after a rescan, `SetLastBlockProcessed`, which writes the best block.
6. `AddWallet`, then `postInitProcess`: resubmit, then mempool sync (core:src/wallet/wallet.cpp:3362-3370), then the
   settings update (core:src/wallet/wallet.cpp:303-308).
7. Unload: `RemoveWallet` always runs `WriteBestBlock()` first (core:src/wallet/wallet.cpp:173-196). Shutdown runs
   `RemoveWallet` for every wallet (core:src/wallet/load.cpp:176-186).

### 7.2 Errors and warnings

The enum values are in core:src/wallet/walletdb.h:45-57. When several errors occur, the highest is returned.

| Result | Value | Raised at | User-visible text (core:src/wallet/wallet.cpp:2416-2454) | Load continues? |
|---|---|---|---|---|
| LOAD_OK | 0 | | | yes |
| NEED_RESCAN | 1 | tx key ≠ txid, only when no `wtxvariant` exists under the key's txid (walletdb.cpp:1033-1035); with a variant it is CORRUPT (§4.6) | `Error reading %s! Transaction data may be missing or incorrect. Rescanning wallet.` | yes, full rescan; post-load writes skipped |
| EXTERNAL_SIGNER_SUPPORT_REQUIRED | 3 | walletdb.cpp:1151-1156 | `... External signer wallet being loaded without external signer support compiled` | no |
| NONCRITICAL_ERROR | 4 | `orderposnext` unreadable (walletdb.cpp:1066-1071) | `Error reading %s! All keys read correctly, but transaction data or address metadata may be missing or incorrect.` | yes; post-load writes skipped |
| TOO_NEW | 5 | unknown mandatory flag | `Error loading %s: Wallet requires newer version of Bitcoin Core` | no |
| UNKNOWN_DESCRIPTOR | 6 | descriptor parse (walletdb.cpp:772-782) | `Unrecognized descriptor found. Loading wallet %s ...` | no |
| LOAD_FAIL | 7 | `wkey` (legacy path, walletdb.cpp:734-740); a write failure during reorder (wallet.cpp:955-956, 973-974) | `Error loading %s` | no |
| UNEXPECTED_LEGACY_ENTRY | 8 | walletdb.cpp:549-554 | `Unexpected legacy entry in descriptor wallet found. ...` | no |
| LEGACY_WALLET | 9 | walletdb.cpp:456-460 | `Error loading %s: Wallet is a legacy wallet. ...` | no |
| CORRUPT | 10 | every other failure: per-record strings in §4, including tx key ≠ txid when a variant exists (transaction.h:248-253, walletdb.cpp:1045-1047); any exception (walletdb.cpp:1179-1189); upgrade failure (1204-1208) | `Error loading %s: Wallet corrupted` | no |

These sit beside other failures:

- the database-level failures of §1.2 and §2.2;
- `Failed to rescan the wallet during initialization`, the prune message and the assumeutxo message
  (core:src/wallet/wallet.cpp:3296-3341);
- the cross-chain error.

The `bitcoin-wallet` tool accepts `LOAD_OK`, `NONCRITICAL_ERROR` and `NEED_RESCAN` (core:src/wallet/wallettool.cpp:70-72).

The audit of WF-170 finds these before the file is open. `loadwallet` and `restorewallet` still report them where Core
does, after `Wallet loading failed. ` (core:src/wallet/wallet.cpp:296-301). A wallet without a `flags` record is
`Wallet corrupted` to us; Core 32.1 ends instead (probe:unknown-flag).

### 7.3 What Core writes during a plain load and unload

The input file has no hot journal, and no user action follows the load.

| # | Write | Condition | Record changes? | How our file avoids a change |
|---|---|---|---|---|
| W1 | `.tmp_*` file created and removed in the wallet directory | every open (sqlite.cpp:263) | no record change; the directory is touched | unavoidable; not in `wallet.dat` |
| W2 | SQLite hot-journal rollback | a hot journal is present | yes (pages) | WF-171 |
| W3 | `CREATE TABLE main`, application id, user_version | `main` missing (sqlite.cpp:332-346) | yes | always have `main` |
| W4 | `version` | absent or ≠ 320100, after `LOAD_OK` | yes | WF-122 |
| W5 | `tx` × k and `orderposnext` | any tx without `"n"` | yes | WF-062 |
| W6 | lhcache records and `flags` | bit 2 clear and the wallet unlocked | yes | WF-058, WF-120 |
| W7 | `mkey` erased | private keys disabled, `mkey` present, no ckeys | yes | never write that state |
| W8 | `tx` (abandon) for the coinbase and every wallet tx spending it | a coinbase that is Inactive after `updateState`: stored as Inactive and not abandoned, or stored Confirmed in a block the opener's chain lacks or has outside its active chain (§4.6) | yes | WF-065 avoids the first case. The second is **unavoidable**: it depends on the opener's chain, not the file. A chainless opener (`bitcoin-wallet info`) hits only the first case |
| W9 | `walletdescriptor` for **every active descriptor** (one transaction each), plus cache records for new indices | **always**; top-up writes the descriptor unconditionally (scriptpubkeyman.cpp:1100-1107, 1162) | no, if `range_end ≥ next_index + keypool` and the string equals Core's; otherwise yes | WF-051, WF-131 |
| W10 | `tx`, `wtxvariant`, `orderposnext`, `bestblock*` from the rescan; `bestblock*` every interval (wallet.cpp:1935-1936, 1971, 1990-1994) and at the end (wallet.cpp:3345) | the stored locator's fork is not the tip | yes | WF-132 |
| W11 | `tx` metadata | a state-index change from mempool sync, e.g. Inactive → InMempool (transaction.cpp:69-75, 89-91; wallet.cpp:3362-3370), or a different canonical variant | bytes identical for Inactive ↔ InMempool; changed for a new canonical variant | WF-066 |
| W12 | `bestblock` (empty) and `bestblock_nomerkle` | **every unload and shutdown** (wallet.cpp:179, 4619-4632) | no, if both already equal Core's values for the same tip | WF-068 |
| W13 | `bestblock*` every 144 blocks, or when a block touched a wallet tx | while loaded (wallet.cpp:1594-1596) | yes | n/a (the chain moved) |
| W14 | settings.json | `load_on_startup` given | not the wallet file | n/a |

Consequence: Core **always** issues SQL writes during a plain load and unload (W9, W12). The file's bytes
change even when no record does (probe:load-writes).

| Id | Requirement | Verified by |
|---|---|---|
| **WF-130** | The test "Core opens and closes our wallet with zero writes" MUST be specified as **zero record-level changes**: the sorted record sets from `bitcoin-wallet dump` before and after are equal. It MUST NOT be a file hash or mtime comparison, and W1, W9 and W12 are expected. W8 is an allowed change when the opener lacks the coinbase's block; the test SHOULD use an opener whose active chain contains every block the wallet records. The expected record set depends on the opener's `-keypool`: W9 leaves records unchanged only when every active ranged descriptor has `range_end ≥ next_index + <opener's -keypool>` (scriptpubkeyman.cpp:1121, 1161-1162). The test MUST record the opener's `-keypool`. Core's functional framework writes `keypool=1` (core:test/functional/test_framework/util.py:541) | probe:load-writes |
| **WF-131** | Before releasing a wallet, every active ranged descriptor MUST satisfy `range_end ≥ next_index + 1000` (Core's default `-keypool`), with its cache complete | probe:keypool |
| **WF-132** | Write `bestblock_nomerkle` only for a block that every descriptor's scripts have been scanned through, **over each range as it was when that block was scanned**. That is Core's meaning of the record. Core extends ranges to its own `-keypool` at load (wallet.cpp:3219) and on use (scriptpubkeyman.cpp:1171-1191), then rescans only from the locator fork, and only if the tip differs (wallet.cpp:3262-3281). It does not rescan blocks for indices added later. So the WF-131 extension at release does not oblige us to rescan; scripts it adds are covered from the next block on, as in Core | probe:load-writes, `wallet_reorgsrestore.py` |

---

## 8. Datadir locking

- `LockDirectory` creates `<dir>/.lock` with `fopen(..., "a")` (core:src/util/fs_helpers.cpp:53-80). It takes an
  `fcntl(F_SETLK)` write lock over the whole file (`l_start=0`, `l_len=0`) (core:src/util/fs.cpp:45-77).
- bitcoind locks the **network** datadir and the blocks directory (core:src/init.cpp:1230-1246). A second process
  gets `Cannot obtain a lock on directory %s. Bitcoin Core is probably already running.`
  (core:src/init.cpp:1237; test core:test/functional/feature_filelock.py:33-38).
- A lock already held by the same process counts as success (core:src/util/fs_helpers.cpp:58-61).
- There is no lock in the wallet directory (§1.3).
- The `bitcoin-wallet` tool takes no directory lock; it relies only on the SQLite lock
  (core:src/wallet/wallettool.cpp, whole file).
- The same POSIX caveat applies: closing any fd on `.lock` in the holding process drops the lock (§2.5 quote).

**WF-150** We MUST take `.lock` in our network datadir and blocks directory with the same mechanism and message.
Before opening a wallet we MUST also refuse when the wallet directory is the wallet directory of a datadir whose
`.lock` another process holds (a probe with `F_GETLK`, never `F_SETLK` on a foreign lock file). This is a decision,
because Core's own wallet lock may be dropped (§2.5, U-3). Verified by: `feature_filelock.py`, probe:lock-drop.

Scope of WF-150:

- **Covers** only a Core whose wallet directory lies inside a datadir we can find and test, that is, a datadir we
  share or a `wallets/` beside its `.lock`.
- **Does not cover** a Core started with `-walletdir` outside any datadir, because nothing there holds a `.lock`
  (§1.3). It also does not cover a Core whose datadir we do not know. In those cases only WF-171, WF-172 and WF-174
  stand between two writers.

---

## 9. `bitcoin-wallet` tool and the dump format

The commands (core:src/wallet/wallettool.cpp:94-176):

- `create`: requires a name; makes a SQLite descriptor wallet with flags `DESCRIPTORS` only, generates the 8
  descriptors and tops up (core:src/wallet/wallettool.cpp:28-39, 115-130).
- `info`: requires an existing wallet. It **runs the full `LoadWallet`**, so W4-W8 can happen. It does no top-up
  and has no chain (core:src/wallet/wallettool.cpp:41-77, 131-138). Core's own test marks "should not write" as a
  TODO (core:test/functional/tool_wallet.py:149-180).
- `dump`: opens the database only, with no `CWallet` load (core:src/wallet/wallettool.cpp:139-162).
- `createfromdump`: see below (core:src/wallet/dump.cpp:122-291).

Dump file (core:src/wallet/dump.cpp:24-110):

```
BITCOIN_CORE_WALLET_DUMP,1\n
format,sqlite\n
<hex key>,<hex value>\n        (one per record, in the order of "SELECT key, value FROM main")
checksum,<hex of SHA256d over every preceding line, newlines included>\n
```

- The hex is lowercase `HexStr` of the raw stored blobs (core:src/wallet/dump.cpp:88-90).
- The checksum is `HashWriter` (double SHA-256) over the exact line bytes (core:src/wallet/dump.cpp:46, 60, 71, 92,
  101; core:src/hash.h:120-128; core:src/serialize.h:260-261). It is printed in memory order.
- The cursor query has no `ORDER BY` (core:src/wallet/sqlite.cpp:612). Records come in the order of their rowids
  (probe:dump-order).

`createfromdump` (core:src/wallet/dump.cpp:122-291):

1. Check the magic, the version 1 and `format,sqlite`.
2. Create a new database (`require_create`).
3. Write each record inside one transaction. Empty keys or values are skipped but still hashed.
4. Compare the checksum.
5. Commit, or abort and remove the files.
6. No wallet load happens.

Its errors are tested in core:test/functional/tool_wallet.py:248-322.

| Id | Requirement | Verified by |
|---|---|---|
| **WF-160** | The test oracle MUST compare dumps as **sets of record lines**, dropping the magic, format and checksum lines; a checksum check MAY verify each file on its own. An equality claim MUST exclude or normalise fields that differ between runs: `creation_time`, `nTimeReceived`/`timesmart` (pin with `setmocktime`), random seeds (import fixed descriptors instead of `createwallet` defaults), and `mkey` salt and iteration count (compare decrypted keys instead) | probe:dump-order |
| **WF-161** | The oracle MUST run `bitcoin-wallet dump` on a copy taken while no process holds the wallet. It MUST NOT use `info`, which writes | `tool_wallet.py` |

---

## 10. Safety rails

### 10.1 The plan's candidate rails, checked against the source

| Candidate (plan:164-169) | Verdict | Grounds |
|---|---|---|
| Pre-write audit of a wallet we did not last write | **keep** | Core tolerates states we must not build on: unknown ids, Unrecognized tx states, tampered key/pubkey pairs (§4) |
| Copy before open (journal recovery is a write) | **keep, corrected**: copy `wallet.dat` only, after the journal rule has passed (WF-019, WF-171); audit the copy first | §1.3; a journal at all means another opener or a crash (WF-171); Core also writes at open (W1-W3) |
| Last-writer detection by a sidecar outside `wallet.dat` | **keep, specified; outside the wallet directory** | Core never touches or lists a stray file inside a wallet directory (§1.3, §1.4), but a directory that held only `wallet.dat` is expected to be empty without it: Core's tests move the file away and `rmdir` (core:test/functional/wallet_startup.py:43-44, core:test/functional/wallet_multiwallet.py:143-149). The sidecar MUST hold a hash of the sorted record set as we left it; any difference means another writer |
| Refuse on an unparsed descriptor, undecodable tx, legacy record, unknown mandatory flag | **keep** | Core does the same: UNKNOWN_DESCRIPTOR, CORRUPT, UNEXPECTED_LEGACY_ENTRY, TOO_NEW (§7.2) |
| Never advance `bestblock` unless every descriptor was scanned | **keep** | WF-132 |
| Never modify or delete records we do not understand | **keep** | Core ignores and keeps them (§4.1) |
| Never open `wallet.dat` through a second fd while it is loaded | **keep, extended** | §2.5. Core itself does this (db.cpp:132-140), so the rule covers our `listwalletdir` (WF-004). Core's lock alone cannot be trusted (WF-150) |
| Rollback journal only, never WAL | **keep, strengthened**: refuse WAL files | WAL is a file property (§2.5) |
| Treat a file given to `restorewallet` as hostile | **keep, specified** | Core checks only the header, the `main` table name and `integrity_check`; it creates `main` if absent (§2.1-2.2) |
| Explicit open flags and absolute paths | **keep** | WF-021 |
| Filesystems without working advisory locks | **keep, strengthened**: refuse network and FUSE filesystems unless the operator opts in, then run a self-test | locks are advisory POSIX locks (§2.5); a same-host test proves nothing about another host; Core has no detection |

### 10.2 Rails as requirements

| Id | Requirement | Verified by |
|---|---|---|
| **WF-170** | Before the first write to any wallet whose record-set hash differs from our sidecar, or that has no sidecar: (1) copy `wallet.dat` alone, never the journal (WF-171 has already refused when one exists, except in its own-crash case); (2) open the copy and apply WF-173; (3) run every check in §4-§6 plus WF-060, WF-061, WF-063 and WF-101, and on mainnet the one for private keys (`06` SE-082); (4) refuse on any failure, and delete the copy. Only then open the original (WF-019). **Where the copy goes:** outside the wallet directory tree, under our own network datadir, in a directory of its own (`<network datadir>/rbw-wallet-copies/<SHA-256 of the canonical path of wallet.dat>/`, the parent and the per-wallet directory both mode 0700 — the digest is the same one the sidecar of WF-172 is named with). The file has mode 0600 and a name that is never `wallet.dat` (`<escaped wallet name>-<UTC time>.sqlite`). The reason: Core's `listwalletdir` lists any directory under the wallet directory that holds a `wallet.dat` (core:src/wallet/db.cpp:33-40). When the wallet directory is the network datadir itself, because `wallets/` does not exist (core:src/wallet/walletutil.cpp:24-30), the copy directory lies inside the walk; it is still never listed, because the walk lists only directories holding `wallet.dat`, and regular files only at depth 0 (core:src/wallet/db.cpp:33-57). **Reporting:** the copy MUST be reported with a log line giving its path when made, and its path in the wallet's status output. **Deletion:** the copy MUST be deleted once an `encryptwallet` or `walletpassphrasechange` of that wallet has committed, because an unencrypted or old-passphrase copy must not outlive it. All copies in the wallet's directory go, whatever name the wallet had when they were made (a name in the wallet directory, a path, a link), and with them the file that a backup left there when its process died. A process can die between the two: before the commit the sidecar of WF-172 gets a line `copies <SHA-256 of the new master key record's value>`, and the next load deletes the copies when the wallet has that master key, but for the one it has just made itself. When the wallet does not have it, nothing was committed, and the copies stay. The line goes in both cases. When a deletion fails, it becomes `copies now`: each load tries again, whatever master key the wallet has by then, and no later change of the passphrase takes that back. When the line cannot be written, `encryptwallet` fails with Core's -16 before anything has changed. `walletpassphrasechange` goes on: only the deletion right after its commit removes the copies then, and a process that dies before it leaves them. But while an earlier deletion is still due it is refused, and nothing changes: the sidecar can have that one under the master key that would go, and the next load would believe that nothing had been committed. The copies go by the place of the wallet, whoever put a file there: when somebody replaces `wallet.dat` by hand while the line is `copies now`, the older copies of that other wallet go too, but for the one that its load has just made. A copy too few is no loss then, for the keys were encrypted in the file, and one with plain keys too many is. **Residual:** a line that still names a master key says only that an encryption had begun. When the process died there and `wallet.dat` was replaced before the next load, the wallet that is there now does not have that master key: the line goes and the older copies stay, with the plain keys that they can have, because nothing tells whether that encryption was ever committed, and when it was not they can be the only copies of the keys. An operator who replaces a file after such a crash removes them by hand. The user MAY delete it at any time; nothing depends on it. Copies that pre-release builds made before 2026-12-08, flat in `<network datadir>/rbw-wallet-copies/`, are not moved or deleted: an operator removes them by hand. **Own crash:** in the own-crash case of WF-171, the copy is taken after SQLite's recovery, through the SQLite backup API on our own connection (WF-006), never by a plain file copy, and it is audited before any write | roundtrip with tampered copies |
| **WF-171** | A `wallet.dat-journal` that exists **at all**, whatever its header, means another program has this wallet open, or one crashed. Core keeps the file for as long as it has the wallet loaded and removes it at a clean stop (probe:journal-life, `conformance/probes/STATUS.md`; §2.5). We MUST refuse the wallet and report why, unless one of two things holds. **(a)** The open marker of WF-172 names a previous opener that was us and whose process is gone. We then proceed, and SQLite's playback of a hot journal at our first read is the recovery of our own crash. **(b)** The operator passed `-rbwforcejournal=<wallet name>` after confirming that no Core or other program has the wallet open. In every other case we MUST NOT let SQLite read the original. Why it matters: if Core's lock has been dropped (§2.5) while Core is mid-transaction, the journal looks hot to us, because it exists, no lock is visible and its first byte is not 0 (crate:libsqlite3-sys-0.41.0/sqlite3/sqlite3.c:65476-65486). Our first read would then roll back Core's transaction (crate:libsqlite3-sys-0.41.0/sqlite3/sqlite3.c:65655, 65729). **Residual:** SQLite creates the journal only at the first page write of a transaction (crate:libsqlite3-sys-0.41.0/sqlite3/sqlite3.c:66438-66449), so a wallet Core has loaded and not written to since has no journal. Every load writes when the wallet has at least one active descriptor (W9: core:src/wallet/wallet.cpp:2630-2638, 3219; core:src/wallet/scriptpubkeyman.cpp:1100-1107, 1161-1162). The wallets that can sit loaded in Core with no journal are therefore: those with no active descriptor, such as a blank wallet (which holds only flags, version and the best-block records: probe:create-default, `conformance/probes/STATUS.md`) or one holding only inactive imported descriptors; and those whose top-up returns before writing the descriptor because expansion needs private keys it does not have (core:src/wallet/scriptpubkeyman.cpp:1137-1138). Both also require that no rescan ran (core:src/wallet/wallet.cpp:3281) and that no tx or block write happened (W8, W10, W11, W13). For those, this rule does not fire, and WF-174 and WF-150 are all that is left (`06-security.md` SE-083). **A journal with nothing to play back** (a crash after a commit: its header is zeroed) is not touched by SQLite when it is opened, and SQLite removes a journal only when it has used it itself. At the close of a wallet that was recovered, we therefore write the header's `user_version` as it is when the journal is still there, so that SQLite takes the journal over and removes it. A wallet that was only read is not written to: its journal and its sidecar stay as they were | probe:kill9, probe:journal-life, probe:lock-drop |
| **WF-172** | Keep the sidecar `<network datadir>/rbw-wallet-state/<SHA-256 of the canonical path of wallet.dat>/state` (names fixed here; both directories 0700, the file 0600), with two parts, and between them at times the line about the copies of WF-170. Nothing of ours is ever left in the wallet directory. A wallet whose directory was moved, or that another datadir of ours used, has no sidecar, which is the case of another writer (WF-170, WF-171). **Record-set hash:** the SHA-256 of the sorted dump record lines at our last clean close, and our version. A hash that does not match is no proof of tampering, only of another writer; it triggers WF-170. **Open marker:** our pid, the process start time, the boot id, the hostname, the wallet path and the inode of `wallet.dat`. It is written before `sqlite3_open_v2` on the original and cleared at a clean close. Every write uses a temp file, fsync and rename. On open with a journal present (WF-171), the marker shows our own crash only when: the hostname matches; the boot id matches and no process with that pid and start time exists, or the boot id differs; the path matches; and the inode is the one `wallet.dat` has now, since the sidecar outlives a wallet directory that was removed or replaced. A wallet that is made has no inode until it is made: the marker is written a second time then. A different hostname means the directory is shared with another host, and is refused. A program that writes no record (`dump`) MAY skip WF-170; its close then keeps the hash that was there. An open that is refused puts the sidecar back as it was. **One at a time:** an open, a close, the reopening of WF-178 and a restore (WF-007) hold an exclusive `flock` on the sidecar's directory: an open from before it asks whether the wallet is locked until it has the wallet or is refused, a close from before it gives up SQLite's lock until the marker is cleared, a restore from before it makes `wallet.dat` until its copy is on the disk, and once more while it removes what it made for a wallet that cannot be loaded. SQLite's lock does not order them, because the marker is written before that lock is taken: of two opens at once the one that lost would put back the sidecar it had found, and after a crash of the other the wallet would be refused as another program's (WF-171). A restore has no such lock, and a new wallet could be made in the file it copies to. An open or a restore that finds the directory locked is refused with Core's lock text, and leaves the wallet and its sidecar as they were. An open that is to make a wallet looks for `wallet.dat` again once it holds the directory, and refuses one that is there with Core's text. A close waits for up to 10 s, and after that leaves the marker. The reopening of WF-178 waits as long, and without the directory it closes the wallet all the same and does not open it again: the journal can hold plain keys. A close of that wallet later on leaves the sidecar alone. A restore, and an import of a dump, that is to remove its files waits as long too. When the directory is still locked or another program has the wallet by then, it removes nothing and logs that; when `wallet.dat` is another file, no file goes, and it logs that too. A restore can remove the directory of the sidecar too: a lock on a directory that is no longer at its path does not count. The lock needs no room on the disk once both directories are there: their mode is set only when it is another one, because a full ZFS dataset refuses every `chmod`. Where the filesystem has no such lock (`EOPNOTSUPP`, `ENOSYS`), they go on without it. Any other error of `flock` (`ENOLCK`) is one of theirs too, and no turn. On NFS, Linux keeps the lock of a directory to itself, so it orders only the programs of one machine (`linux:fs/nfs/dir.c:62-69`, v6.12). **Size:** the sidecar MUST stay under 4096 bytes. When the wallet directory is the network datadir itself, Core's walk enters our directories and lists none of them: they hold no `wallet.dat` (core:src/wallet/db.cpp:33-57) | probe:load-writes, probe:kill9 |
| **WF-173** | Hostile-file check on `restorewallet`, on loading any wallet we did not create, and on `createfromdump` input. The file MUST pass all of these, or is refused: `sqlite_master` holds exactly `table main` with Core's SQL text and its automatic index `sqlite_autoindex_main_1`, nothing else (no triggers, views, other tables or indexes); header bytes 18/19 = `01 01`; `application_id` and `user_version` as in §2.4; the open settings of WF-029; `integrity_check` = ok; every key and value has storage class BLOB. What `sqlite_master` holds beside Core's table is refused before `integrity_check` runs, because that works out the expressions of an index or a column of somebody's for every record. A schema that cannot be read, or has no table, goes on to `integrity_check`, which has Core's text for a damaged file | probe:restore-hostile, `rbw-walletdb` `an_expression_in_the_file_is_not_worked_out` |
| **WF-174** | **Filesystem rule.** Before the raw header read of WF-019, `statfs` the wallet directory and refuse a network or FUSE filesystem unless the operator opts in with `-rbwallownetfs`. The refused `f_type` values are NFS `0x6969`, SMB `0x517B`, CIFS `0xFF534D42`, SMB2 `0xFE534D42`, 9p `0x01021997`, FUSE `0x65735546` (virtiofs included), AFS `0x5346414F` and Ceph `0x00c36400` (sys:/usr/include/linux/magic.h:7, 9, 39, 51, 66-68, 79). The reason: on NFS mounted with `local_lock=all` or `nolock`, and on other network filesystems, the same-host test below passes while another host can lock too. **Self-test.** After taking the exclusive lock, check that a second process cannot `BEGIN EXCLUSIVE` on the file. If it can, the filesystem does not enforce the lock: refuse to open. The test is run by a helper that the launcher starts, since the launcher is the only process that runs programs (`06-security.md` SE-011, SE-012; `rbw-walletd` has no `execve` under seccomp, `06-security.md:135`). It cannot be a fork of `rbw-walletd`, which is threaded (`03-wallet-engine.md` WE-003) and may not exec. It cannot run in-process either: a second in-process connection is answered by SQLite's per-inode table without asking the filesystem (crate:libsqlite3-sys-0.41.0/sqlite3/sqlite3.c:43133-43149), so it proves nothing, and it opens a second descriptor, which WF-177 forbids. **Limits.** The self-test proves only that this filesystem enforces locks. It does not prove that Core is not writing: if Core has lost its lock (§2.5), the test passes because we hold the lock. **Conformance runs.** Kata guests see their shared directories as virtiofs, so conformance runs there need `-rbwallownetfs` or a local disk (U-17) | probe:lock-selftest |
| **WF-175** | Never write a record whose bytes Core would rewrite on its next load (W4-W9). We MUST emit exactly Core's encoding (WF-051, WF-062, WF-068, WF-120, WF-122, WF-131) | probe:load-writes |
| **WF-176** | Keep Core's write grouping for multi-record operations (encrypt, descriptor setup, top-up) inside one SQLite transaction. Any operation that writes more than one record MUST be one transaction (stricter than Core's separate autocommits) | `kill -9` test (plan:308) |
| **WF-177** | Hold one connection per wallet. Never touch the file through anything but that connection while loaded. Never place it on a path reached through a symlink to `wallet.dat` itself (NOFOLLOW). **The list of open files.** Core has none. Ours keeps the files that this process's connections have open, by device and inode (`rbw_walletdir::files`), so that no such file is opened by `std`, under any name, and none gets a second connection, which is refused with Core's lock text before SQLite opens a second descriptor. A file leaves the list in the same hold of the list as the `sqlite3_close` of its connection, as SQLite ends its own per-inode record and closes the descriptor under one lock (crate:libsqlite3-sys-0.41.0/sqlite3/sqlite3.c:44267-44287): a file that was removed while it was open is gone once it is closed, and the filesystem can give its device and inode to the next new file at once, which must not find them on the list. A close that SQLite refuses leaves the connection open (crate:libsqlite3-sys-0.41.0/sqlite3/sqlite3.c:193929-193933), and the file on the list. Verified by: `a_file_removed_while_open_leaves_the_list_with_its_close` in `crates/rbw-walletdb/src/sqlite/tests.rs` | probe:lock-drop |
| **WF-178** | After `encryptwallet` commits, we MUST close the wallet's connection, check that `wallet.dat-journal` is gone, and only then reopen; if the journal remains, refuse to reopen and report it. The reason: in exclusive mode only the journal's 28-byte header is zeroed at commit, and the rest of the file keeps the page images written into it (§2.5). Both the encryption transaction and the `VACUUM` that follows it (core:src/wallet/wallet.cpp:916-918) journal the pages they overwrite. `VACUUM`'s copy back into the main file runs inside a transaction on the main database (crate:libsqlite3-sys-0.41.0/sqlite3/sqlite3.c:166052-166057). So page images holding plaintext key bytes can stay in `wallet.dat-journal` until the wallet is closed: either live from before encryption, or in the slack space that `VACUUM` is meant to clear from the main file (core:src/wallet/wallet.cpp:916-917). Core does not close or reopen after encrypting (core:src/wallet/wallet.cpp:905-922; the RPC reply asks only for a new backup, core:src/wallet/rpc/encrypt.cpp:281), so a Core-encrypted wallet keeps this residual until Core unloads it or stops | probe:encrypt-journal |
| **WF-179** | Once the encrypted keys are committed, an `encryptwallet` that cannot unlock them or cannot write the new descriptors ends the wallet process (`06` SE-084 for the copies), after the `VACUUM` and with the file closed for good, so that a call that waited for the lock writes nothing more. The reason: a process that went on would have the new descriptors active in memory and none of them in the file. The same holds when the file cannot be closed and opened again (WF-178). In each case `debug.log` names a journal that is still there. A `VACUUM` that fails at this point ends nothing, as in Core: the wallet is encrypted and its new keys are in the file, and there is the warning of WF-031. **Before that transaction** (ours) set `secure_delete` on the connection and run a `VACUUM`. When that fails, because the disk has no room for a second copy of the file, `encryptwallet` fails with Core's -16 and nothing has changed. Otherwise the file holds each key once, and what SQLite deletes is overwritten with zeros, also when the last `VACUUM` fails or the process dies before it. Only that one is thorough: SQLite overwrites a deleted record where it is and, since 3.55, the free room of a page that it builds anew, but it promises nothing about other copies that moving a record leaves behind (`rebuildPage`, crate:libsqlite3-sys-0.41.0/sqlite3/sqlite3.c:81817-81889) | roundtrip |
| **WF-184** | The descriptors of a wallet that another program wrote last (WF-170: no sidecar, or a record-set hash that does not match) MUST NOT name more than 10,000,000 positions together: for each descriptor the larger one of `range_end` and `next_index` counts. All descriptors are counted before the first one is loaded, so such a file is refused before any script is derived, with an error of ours in `debug.log`, and the wallet counts as `CORRUPT`. The reason: a load derives the scripts of every position of a range and keeps them (core:src/wallet/scriptpubkeyman.cpp:1496-1527), and the top-up after it goes on up to `next_index` (core:src/wallet/scriptpubkeyman.cpp:1119-1132), so a file of a few hundred bytes that names 2^31 positions would keep the wallet process busy for hours and take all memory. One range that is imported has at most 1,000,000 (core:src/rpc/util.cpp:1338-1340). A wallet that we left as it is now has no limit: it is opened with as many as it has. **Residual:** a backup of such a wallet with more than that is refused by `restorewallet`, and Core opens it | `rbw-walletdb` `the_positions_have_a_limit`, `rbw-spkm` `a_load_has_a_limit`, `rbw-wallet` `a_backup_with_too_many_addresses`, fuzz target `wallet` |

### 10.3 Deliberate deviations from Core

Each of these refuses a file that Core 32.1 would load. Refusing fails closed: the user can still open the wallet
in Core.

| Rule | Core 32.1 | Consequence |
|---|---|---|
| WF-040: reject trailing bytes in a parsed field | ignores them (core:src/wallet/walletdb.cpp:486-505) | a file from a future Core that appends fields to a record is refused |
| WF-024: refuse a WAL header, and a `wallet.dat-wal` | follows the header (§2.5), and reads the other file | a file someone switched to WAL is refused, and so is one beside a file of that name |
| WF-173: no file without `main`, no key or value that is not a BLOB | makes the table (W3); reads a TEXT as its bytes (core:src/wallet/sqlite.cpp:470-494) | a file that is not whole, or was written to by another program, is refused |
| WF-066: the `wtxid` in a `wtxvariant` key is the hash of its transaction | does not look (core:src/wallet/walletdb.cpp:1007-1014) | a tampered key is refused |
| WF-056: cache values exactly 74 bytes | reads a vector and decodes 74 bytes (core:src/wallet/walletdb.cpp:806-809) | a malformed cache is refused rather than read past its end |
| WF-060: plain key must derive its pubkey | skips the check (core:src/wallet/walletdb.cpp:873) | a tampered key/pubkey pair is refused |
| WF-061: type byte ≤ 3, active id must exist | casts the byte unchecked; an unknown id is CORRUPT | a stray type byte is refused |
| WF-063: key/txid mismatch without a variant | NEED_RESCAN and a full rescan (§4.6) | refused instead of rescanned |
| WF-101: consistent encryption across descriptors | checks only within one descriptor (§5) | a wallet that would never unlock is refused at load |
| WF-121: no `flags` record | aborts the process (§4.5, §6) | refused with an error |
| WF-171: journal present | opens and plays back a hot journal | refused unless it is our own crash or the operator overrides |
| WF-174: network and FUSE filesystems | no check | refused unless the operator opts in |
| WF-184: at most 10,000,000 positions in the descriptors of a file of another program | derives as many as the file names | refused; Core opens it |
| WF-180: bounds on a BDB file | none (§10.4) | a file that Core reads only after hours, or with gigabytes of memory, is refused |
| WF-181: WF-060 for a legacy `key` record | skips the check when the record has a hash (core:src/wallet/walletdb.cpp:330-346) | a tampered pair is refused |
| WF-182: an HD chain counter above the number of keys | derives that many keys | refused with an error of ours |

### 10.4 Legacy Berkeley DB files (M4)

A legacy wallet is read only for `migratewallet`. The file is attacker input: anyone can hand one over as a
path. `rbw-bdb` reads it without the BDB library and without SQLite, and never writes it.

| Rule | Requirement | Verified by |
|---|---|---|
| **WF-180** | Read the file as Core does (core:src/wallet/migrate.cpp:529-724): the same checks, in the same order, with the same texts. Add these bounds: every record and every index inside its page; the data of an overflow page inside its page; no more overflow page reads than the file has pages; no more record bytes than the file has bytes; a page reached a second time is not read again, after the same level check as Core's. Each bound has a text of ours. A file that Core reads to the end gives the same records. Core 32.1 never ends on an overflow page that points at itself with no data, takes time exponential in the depth of internal pages that share children, and holds a copy of an overflow chain for each record that points at it | `rbw-bdb` tests: every refusal, both byte orders, page sizes 512 to 65536, every truncation and single-byte change of a small file, loops and shared pages |
| **WF-181** | Load the legacy records in Core's order, with Core's results and texts (core:src/wallet/walletdb.cpp:544-749). A `key` record whose private key does not give its public key is refused, also when its hash is right. A wallet with both `key` and `ckey` records is `CORRUPT`, with a text of ours: Core asserts (core:src/wallet/scriptpubkeyman.cpp:334) | `rbw-spkm` `legacy_tests` |
| **WF-182** | Make the migration's descriptors as Core does (core:src/wallet/scriptpubkeyman.cpp:534-824). Where Core asserts, the migration fails. An HD chain whose counter is above the number of the wallet's keys is refused: each key a chain gives out is written as a record, and Core would derive that many keys | `rbw-spkm` `legacy_tests` |

The records of the migrated wallet, its backup and its rollback are not specified here yet: that part is not
built.

---

## 11. Reviewer claims

| Claim | Verdict | Evidence |
|---|---|---|
| `application_id` = network magic | **true**: BE32 of the message start; on disk, bytes 68-71 equal it | core:src/wallet/sqlite.cpp:199, 338-342; core:src/wallet/db.cpp:144-150 |
| `user_version` 0 | **true** | core:src/wallet/sqlite.cpp:27, 206-212 |
| Rollback journal, never WAL | **partly**: Core never sets a journal mode; it would follow a WAL header | §2.5 |
| `locking_mode=exclusive` plus an exclusive transaction at open | **true**: `BEGIN EXCLUSIVE TRANSACTION` then `COMMIT` | core:src/wallet/sqlite.cpp:291-300 |
| Id = SHA256 of the public descriptor string with checksum, in a compat form with apostrophes | **true, with detail**: a single SHA-256; checksum over the compat string; Miniscript keys keep the PUBLIC form | core:src/script/descriptor.cpp:3025-3029, 258-261, 1693-1698 |
| Core recomputes the id on load and refuses with "descriptor ID calculated by the wallet differs from the one in DB" | **false**: no recomputation and no such string at the tag; the stored id is trusted | core:src/wallet/walletdb.cpp:770, 909; core:src/wallet/scriptpubkeyman.cpp:849-855 |
| `walletdescriptor` value: string, u64 creation_time, then i32 next_index, range_start, range_end | **true**; the string is PUBLIC `ToString()` with checksum | core:src/wallet/walletutil.h:105-109 |
| `walletdescriptorkey` = DER privkey plus hash256(pubkey‖privkey) | **true**: `vec` DER, then SHA256d over the raw bytes, no length prefixes | core:src/wallet/walletdb.cpp:227-233 |
| `walletdescriptorckey` = 48-byte AES-256-CBC, IV = first 16 bytes of hash256(pubkey) | **true**: stored as `vec<u8>` (`30` + 48 bytes), no checksum | core:src/wallet/walletdb.cpp:235-242; core:src/wallet/crypter.cpp:111-127 |
| `mkey`: crypted key, 8-byte salt, method 0, iteration count | **incomplete**: a trailing `vec` `vchOtherDerivationParameters` (empty) follows; the key carries a `u32` id | core:src/wallet/crypter.h:50-53 |
| KDF iterated SHA512(passphrase‖salt) giving a 32-byte key and 16-byte IV | **imprecise**: only the first round hashes passphrase‖salt; later rounds hash the previous 64-byte digest | core:src/wallet/crypter.cpp:27-36 |
| `tx`: legacy CWalletTx layout; mapValue `fromaccount`="", `n`, `timesmart` | **true**, and six optional keys exist; unknown keys are now fatal | core:src/wallet/transaction.h:277-286, 336-339 |
| Abandoned = block hash ONE | **true, with index -1** | core:src/wallet/transaction.h:92, 105-106 |
| Conflicted = index -1 | **true, with the conflicting block's hash** (Inactive/InMempool are ZERO/0) | core:src/wallet/transaction.h:96, 108, 120 |
| A missing `n` makes Core rewrite every tx | **overstated**: it rewrites the unordered txs, plus only the ordered txs that must shift | core:src/wallet/wallet.cpp:944-977 |
| Rejects unknown upper-32 flag bits | **true** (TOO_NEW) | core:src/wallet/wallet.cpp:1811 |
| Rejects a too-new `minversion` | **false**: `minversion` is never read | §4.1 |
| Rejects legacy records in a descriptor wallet | **true** (UNEXPECTED_LEGACY_ENTRY) | core:src/wallet/walletdb.cpp:549-554 |
| Rejects an id mismatch | **false** | above |
| Rejects a cache-expand failure | **true** (CORRUPT) | core:src/wallet/scriptpubkeyman.cpp:1503-1505 |
| Rejects mixed encrypted and plain keys | **only within one descriptor** | core:src/wallet/scriptpubkeyman.cpp:857-859 |
| Rejects a tx key that is not the tx hash | **true for every file Core 32.1 writes, false otherwise**. With a `wtxvariant` under the key's txid (Core 32.1 always writes one) the load is CORRUPT; without one it is NEED_RESCAN, then a full rescan | core:src/wallet/transaction.h:248-253; core:src/wallet/walletdb.cpp:99-107, 1033-1035, 1045-1047 |
| Rejects an integrity-check failure | **true when verify is on**, which is the default and RPC `loadwallet`; the startup second open skips it | core:src/wallet/sqlite.cpp:214-245; core:src/wallet/load.cpp:137 |
| Silently rewrites the `version` record | **true** when absent or ≠ 320100, only after `LOAD_OK` | core:src/wallet/walletdb.cpp:1196-1197 |
| Silently runs the last-hardened cache upgrade | **true** when bit 2 is clear and the wallet unlocked | core:src/wallet/wallet.cpp:552-563 |
| Silently tops up the keypool to its own `-keypool` | **true**, and it rewrites every active `walletdescriptor` record even with nothing to add | core:src/wallet/scriptpubkeyman.cpp:1121, 1162 |
| Silently reorders txs | **true** when any tx lacks `n` | core:src/wallet/walletdb.cpp:1199-1200 |
| Silently writes the best-block record | **true**: after a rescan, and on **every unload** | core:src/wallet/wallet.cpp:179, 3345 |
| Rescans from the locator fork | **true** | core:src/wallet/wallet.cpp:3262-3271, 3337 |
| Qt keeps receive requests in `destdata` `rr*` records | **true**: value = serialized RecentRequestEntry | core:src/wallet/walletdb.cpp:1263-1266; core:src/qt/recentrequeststablemodel.cpp:172-184 |

---

## Probes to run on the 32.1 binary

Common setup for every probe:

- Use the pinned 32.1 release binaries in a disposable VM or container, with a scratch datadir `D=$(mktemp -d)`.
  Never use a real datadir.
- Start `bitcoind -regtest -datadir=$D -fallbackfee=0.0001 -daemon`; use `cli` for `bitcoin-cli -regtest -datadir=$D`.
- Mine 101 blocks to a throwaway wallet as needed.
- Dump with `bitcoin-wallet -regtest -datadir=$D -wallet=<w> -dumpfile=<f> dump`, always after `unloadwallet`.
- "Records" means `sed '1,2d;$d' <f> | sort`.
- Inspect files only on copies, with `python3 -I` and `sqlite3`, never on the live file, except where a probe
  says otherwise.

| Probe | Steps | Record |
|---|---|---|
| create-default | `createwallet w`; `unloadwallet w`; dump | Every type prefix and its count: expect 8 `walletdescriptor`, 8 `active*` (4+4), 8 `walletdescriptorkey` (same pubkey), 8 parent and 8 lh cache records, `flags`=`0400000004000000`, `version`=`64e20400`, `bestblock`=`8011010000`, `bestblock_nomerkle`; no `minversion`/`acentry`/`settings`. Decode each `walletdescriptor`: exact string with `h`, `next_index`, `range_end`=1000 |
| desc-id | For each `walletdescriptor`, rebuild the COMPAT string (`h`→`'` in key paths, recompute the checksum), SHA-256 it and compare with the key's id. Repeat after `importdescriptors` with an apostrophe-form descriptor and a Miniscript `wsh(and_v(v:pk(K/0h/*),...))` | match or mismatch; the stored strings keep the imported markers |
| header | On a copy: header bytes 16-23, 56-71; `PRAGMA journal_mode, page_size, auto_vacuum, encoding`; `.schema`; `SELECT type,name,sql FROM sqlite_master` | `01 01` at 18/19; `fabfb5da` at 68; user_version 0; exactly the table and `sqlite_autoindex_main_1`; the page size |
| load-writes | Start with `-debug=walletdb -loglevel=walletdb:trace`. Make `w`, unload, dump A, sha256. `loadwallet w`, no other RPC, `unloadwallet w`, dump B, sha256. Repeat with `stop` instead of `unloadwallet`. Repeat on a wallet written by us | `SQLite Statement:` log lines between load and unload (the write SQL text); records A vs B (expect equal); file hash (expect it to differ); which of W1-W13 appeared |
| journal-life | Watch `ls -la $D/regtest/wallets/w/` at: before load; after load; after `getnewaddress`; after unload; after `stop` | journal presence and size at each point (U-2) |
| kill9 | Loop `getnewaddress` and `kill -9` bitcoind mid-loop. Copy `wallet.dat` plus journal, and separately `wallet.dat` alone. Open each copy in Core | hot-journal header bytes; whether each copy loads; the integrity_check result |
| lock-drop | Load `w`. From a second process: `python3 -I -c` open `wallet.dat`, `BEGIN EXCLUSIVE` with `timeout=0` (expect "locked"). Then `cli listwalletdir`, and retry from the second process. Repeat in two more set-ups: (a) Core started with `-walletdir=$W`, where `W=$(mktemp -d)` lies outside any datadir, with wallet `x` loaded from `$W/x`; (b) with `w` loaded, `cli loadwallet "$D/regtest/wallets/w"` (the absolute path, a different name for the same wallet; expect an error), then retry from the second process | whether the second `BEGIN EXCLUSIVE` succeeds after `listwalletdir` and after the absolute-path `loadwallet`, in each set-up (U-3); whether `wallet.dat-journal` exists at each point. Close the second process without writing |
| lock-selftest | Same as lock-drop, on a tmpfs path and on an NFS or 9p mount if one is available. Run the second opener as a separate program, as WF-174's helper does; also record `stat -f -c %t` of each mount | whether the second opener is refused; the `f_type` value of each mount, a virtiofs mount included (U-17) |
| encrypt-journal | `createwallet j`; `encryptwallet <throwaway>`; while `j` is still loaded, copy `wallet.dat-journal` and check, in the pipe and printing only a count, whether any throwaway secret from before encryption (taken by `listdescriptors true` beforehand, never written to disk) occurs in it; then `unloadwallet j` and check that the journal is gone | the match count while loaded; journal presence after unload |
| flags | On copies, set `flags` to `0400000004000000 \| 1<<36`, to `\| 1<<3`, and delete it; load each | TOO_NEW text; low bit accepted and kept after `setwalletflag avoid_reuse`; the outcome without `flags` (abort expected) |
| unknown-record | On a copy, insert `str("zzunknown")`→`01`, a `destdata` with key `xx`, and `minversion`=`i32 999999`; load and unload; dump | inserted records still present and unchanged; no error |
| tx-encoding | Receive, mine, send, `abandontransaction` on an unconfirmed spend, make a block conflict with `invalidateblock`, and make a witness-malleated variant (re-sign with a different signature); dump | the hash/index pair per state; mapValue keys; `wtxvariant` count per tx; the canonical choice |
| destdata | `createwallet r avoid_reuse=true`; spend a received coin; dump | the `used` record and its value `str("1")` |
| encryption | `createwallet e`; dump; `encryptwallet <throwaway>`; dump; `walletpassphrasechange`; dump | `mkey` key id 1 and its value layout; iterations ≥ 25000; salt kept on change; 16 descriptors, actives repointed; only `walletdescriptorckey` (48 bytes); `PRAGMA freelist_count`=0 after encrypt. Offline, decrypt one ckey with the KDF in §5 and check the pubkey |
| keypool | Make `k` with `-keypool=10`; restart with the default; load; unload; dump. Then the reverse | `range_end` before and after; whether new cache records appear |
| lh-upgrade | On a copy, clear flag bit 2 and delete the lhcache records; load (unencrypted); dump. Repeat encrypted and locked, then `walletpassphrase` | lhcache restored, bit 2 set; nothing until unlock |
| backup | `backupwallet $D/b.dat`; dump the restored copy; header of `b.dat`. Then `backupwallet` onto an existing non-SQLite file | equal record sets; the dest's app id, user_version and page size (U-5); the error text |
| restore-hostile | On copies of a valid backup add: a trigger; a view; a second table; WAL mode (`PRAGMA journal_mode=WAL` then close); and separately a file with a correct header but no `main`. `restorewallet` each | whether Core accepts each, and the record set afterwards |
| settings-shape | `createwallet s load_on_startup=true`; `cat $D/regtest/settings.json`; `unloadwallet s false`; `cat`; `unloadwallet "" false` with no setting | the exact bytes, including whitespace and the trailing newline |
| dump-order | Dump the same unloaded wallet twice; `VACUUM` a copy and dump it | whether the line order is stable and whether it follows the key order (U-4) |
| locator | Mine 300 blocks; unload; decode `bestblock_nomerkle` | count and heights match `LocatorEntries` |
| unused-desc | `addhdkey` on a blank wallet; dump | the `unused(...)` string, range fields, cache records |
| tool-info | Set `version` to 0 on a copy; run `bitcoin-wallet info`; dump | the `version` rewrite; record any other change |
| own-build | On our binary: `PRAGMA compile_options`; check that `load_extension()` is absent and that open flags and pragmas take effect | no `ENABLE_LOAD_EXTENSION`; `DQS=0`; `synchronous`=2; `locking_mode`=exclusive |
| sqlite-version | `grep "Using SQLite Version" $D/regtest/debug.log` (core:src/wallet/walletdb.cpp:67-71) | the SQLite version inside 32.1 (U-1) |
| ext-signer | `bitcoind -help-debug \| grep -i signer` | whether external-signer support is compiled (U-8) |

---

## Unverified

- **U-1** Closed. The 32.1 release says `Using SQLite Version 3.50.4`, the version depends pins
  (probe:sqlite-version). Its compile options were not read.
- **U-2** Closed. probe:journal-life measured on Core 32.1 that the journal exists while the wallet is loaded and is
  gone after a clean stop (`conformance/probes/STATUS.md`). `unloadwallet` without a stop reaches the same
  `sqlite3_close` (core:src/wallet/sqlite.cpp:383-390) but was not reported separately; probe:encrypt-journal
  records it.
- **U-3** Closed. It does: after `listwalletdir` another process gets the exclusive lock of a wallet Core has
  loaded, and Core does not take it back (§2.5; probe:lock-drop).
- **U-4** Closed. `bitcoin-wallet dump` writes records in the order of their rowids, not of their keys; `VACUUM`
  keeps that order (probe:dump-order).
- **U-5** Closed. It preserves all three (probe:backup).
- **U-6** Closed. It does: a load writes rows again with the bytes they had, and the file's bytes change
  (probe:load-writes).
- **U-7** The exact descriptor strings and checksums Core stores for each default type, and the id recomputation
  procedure in probe:desc-id. Resolved by probe:create-default and probe:desc-id.
- **U-8** Closed. It is: `-help-debug` lists `-signer` (probe:ext-signer).
- **U-9** The absence of an `upgradewallet` RPC and of any wallet-directory lock. Both rest on searches of
  `core:src/wallet/` returning nothing, not on a positive reading.
- **U-10** How releases before 32.x treat `wtxvariant` records and `unused()` descriptors. No older source was read.
  Resolved by `wallet_backwards_compatibility.py`, with our files substituted.
- **U-11** Closed. It builds, and `load_extension()` is gone (probe:own-build).
- **U-12** The SQLite default VFS on Linux is assumed to be `unix` (POSIX locks); registration order was not read
  (crate:libsqlite3-sys-0.41.0/sqlite3/sqlite3.c:50441-50480 lists the candidates).
- **U-13** The whitespace of `settings.json` from UniValue's pretty printer; only the call was read. Resolved by
  probe:settings-shape.
- **U-14** Closed. It fails at the preparation of the statements: -4 `SQLiteDatabase: Failed to setup SQL
  statements: SQL logic error`. A file without `main` is loaded, though, as an empty wallet
  (probe:restore-hostile).
- **U-15** That an absolute wallet name stays absolute rests on `std::filesystem` `operator/`, not on Core source.
  Covered by `wallet_multiwallet.py` (core:test/functional/wallet_multiwallet.py:453-460).
- **U-16** The open marker's liveness test (WF-172) uses Linux interfaces: the process start time and the boot id.
  They were not read in any source here, and other platforms need their own equivalent.
- **U-17** Closed. They are virtiofs, and `statfs` says 0x65735546, FUSE_SUPER_MAGIC (probe:lock-selftest).
- **U-18** Closed: `-rbwforcejournal` (WF-171) and `-rbwallownetfs` (WF-174) are in `07-launcher.md` §2.4.
- **U-19** Closed. After `encryptwallet` the journal is there, with the old page images, until `unloadwallet`, which
  deletes it (probe:encrypt-journal).
