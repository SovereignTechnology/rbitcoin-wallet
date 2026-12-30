# 03a: Descriptors, keys, signing and PSBT

The key side of the wallet engine: the descriptor language, the descriptor wallet key model, the keypool, encryption
at the RPC level, signing, PSBT, and the external-signer protocol. The other half of `03-wallet-engine`
(transaction state, balances, coin selection, fees, bumping) is out of scope here. The on-disk records belong to
`05-wallet-file-format`, so this document names the strings and ids the file holds, not the record layout.

## 0. Conventions

- **Pin.** Bitcoin Core v32.1. The tree at `<a Bitcoin Core v32.1 checkout>` identifies as 32.1.0 release
  (`core:CMakeLists.txt:30-34`). Citations are `core:<path>:<line>` against that tree.
- **Crates.** `bitcoin-0.32.102`, `miniscript-12.3.8`, `secp256k1-0.29.1` (the version `bitcoin` 0.32 depends on,
  `crate:bitcoin-0.32.102/Cargo.toml:239-240`), `secp256k1-0.30.0`. Citations are `crate:<name>/<path>:<line>`.
  These are the crates that were compared when this document was written. What is built since step S19 is
  `rbw-keys`, on `secp256k1-0.33.1` and without `bitcoin` (`03` WE-001).
- **Requirements** are `WK-NNN`, where the hundreds digit is the section. MUST, SHOULD and MAY are used as in
  RFC 2119. "Byte-equal" means the same bytes or the same JSON text as Core 32.1 for the same inputs.
- **Verified by** is one of: an existing Core functional test (`test/functional/<name>.py` at the tag), a unit-test
  vector file at the tag, `probe:<name>` (listed in "Facts to confirm on the 32.1 binary"), or `differential` (the
  same calls against Core 32.1 and against us, outputs compared).
- **Placeholders.** `<xpub>`, `<xprv>`, `<tpub>`, `<fpr>` (8 hex), `<addr>`, `<hex>`, `<cs>` (an 8-character
  checksum), `<path>`. No real key material appears anywhere in this document.
- Error codes are written as the number with Core's enum name the first time (`core:src/rpc/protocol.h:65-109`;
  -25 is `RPC_VERIFY_ERROR`, aliased as `RPC_TRANSACTION_ERROR` at `protocol.h:72`, `80`):
  -3 `RPC_TYPE_ERROR`, -4 `RPC_WALLET_ERROR`, -5 `RPC_INVALID_ADDRESS_OR_KEY`, -8 `RPC_INVALID_PARAMETER`,
  -11 `RPC_WALLET_INVALID_LABEL_NAME`, -12 `RPC_WALLET_KEYPOOL_RAN_OUT`, -13 `RPC_WALLET_UNLOCK_NEEDED`,
  -14 `RPC_WALLET_PASSPHRASE_INCORRECT`, -15 `RPC_WALLET_WRONG_ENC_STATE`, -16 `RPC_WALLET_ENCRYPTION_FAILED`,
  -17 `RPC_WALLET_ALREADY_UNLOCKED`, -22 `RPC_DESERIALIZATION_ERROR`, -25 `RPC_TRANSACTION_ERROR`, -1 `RPC_MISC_ERROR`.

---

## 1. The descriptor language

### 1.1 Script expressions and contexts

Core parses a descriptor with a context that starts at TOP and narrows on each wrapper. The contexts are TOP, P2SH,
P2WPKH, P2WSH, P2TR and MUSIG (`core:src/script/descriptor.cpp:1846-1853`). The grammar is documented in
`core:doc/descriptors.md:57-101`; the table below is what the parser enforces (`core:src/script/descriptor.cpp:2375-2796`).

| Function | Allowed in | Error when misplaced (verbatim) | Source |
|---|---|---|---|
| `pk(KEY)` | any context (x-only inside `tr`) | none | `core:src/script/descriptor.cpp:2381-2390` |
| `pkh(KEY)` | TOP, P2SH, P2WSH (inside `tr` it falls through to miniscript) | none at this level | `core:src/script/descriptor.cpp:2392` |
| `combo(KEY)` | TOP | `Can only have combo() at top level` | `descriptor.cpp:2403, 2414` |
| `multi(k,KEY,...)`, `sortedmulti(...)` | TOP, P2SH, P2WSH | `Can only have multi/sortedmulti at top level, in sh(), or in wsh()` | `core:src/script/descriptor.cpp:2505` |
| `multi_a(k,KEY,...)`, `sortedmulti_a(...)` | P2TR | `Can only have multi_a/sortedmulti_a inside tr()` | `core:src/script/descriptor.cpp:2508` |
| `wpkh(KEY)` | TOP, P2SH | `Can only have wpkh() at top level or inside sh()` | `core:src/script/descriptor.cpp:2522` |
| `sh(SCRIPT)` | TOP | `Can only have sh() at top level` | `core:src/script/descriptor.cpp:2535` |
| `wsh(SCRIPT)` | TOP, P2SH | `Can only have wsh() at top level or inside sh()` | `core:src/script/descriptor.cpp:2546` |
| `addr(ADDR)` | TOP | `Can only have addr() at top level`; bad address: `Address is not valid` | `core:src/script/descriptor.cpp:2558` |
| `tr(KEY)`, `tr(KEY,TREE)` | TOP | `Can only have tr at top level` | `core:src/script/descriptor.cpp:2658` |
| `rawtr(KEY)` | TOP | `Can only have rawtr at top level`; `rawtr(): only one key expected.` | `descriptor.cpp:2664, 2677` |
| `unused(KEY)` | TOP | `Can only have unused at top level`; `unused(): only one key expected`; `unused(): key cannot be ranged` | `core:src/script/descriptor.cpp:2684-2698` |
| `raw(HEX)` | TOP | `Can only have raw() at top level`; `Raw script is not hex` | `core:src/script/descriptor.cpp:2711` |
| miniscript | P2WSH and P2TR leaves only | `Miniscript expressions can only be used in wsh or tr.` | `core:src/script/descriptor.cpp:2725` |
| anything else | | `A function is needed within P2SH` / `... within P2WSH` / `'%s' is not a valid descriptor function` | `core:src/script/descriptor.cpp:2788-2794` |

Further rules, all from the parser:

- **Multisig limits.** `multi`/`sortedmulti` take 1 to 20 keys (`MAX_PUBKEYS_PER_MULTISIG`,
  `core:src/script/script.h:35`): `Cannot have %u keys in multisig; must have between 1 and %d keys, inclusive`
  (`core:src/script/descriptor.cpp:2450`). `multi_a`/`sortedmulti_a` take 1 to 999 (`MAX_PUBKEYS_PER_MULTI_A`, `core:src/script/script.h:38`):
  `Cannot have %u keys in multi_a; ...` (`core:src/script/descriptor.cpp:2453`). Bare multisig at TOP takes at most 3:
  `Cannot have %u pubkeys in bare multisig; only at most 3 pubkeys` (`core:src/script/descriptor.cpp:2464`). A P2SH redeem script
  larger than 520 bytes fails with `P2SH script is too large, %d bytes is larger than %d bytes`
  (`core:src/script/descriptor.cpp:2471`, `MAX_SCRIPT_ELEMENT_SIZE` at `core:src/script/script.h:29`). Threshold errors: `Multi threshold '%s' is
  not valid`, `Multisig threshold cannot be %d, must be at least 1`, `Multisig threshold cannot be larger than the
  number of keys; threshold is %d but only %u keys specified` (`core:src/script/descriptor.cpp:2375-2510`).
- **Taproot tree.** `TREE` is a leaf `SCRIPT` or `{TREE,TREE}` (`core:doc/descriptors.md:94-96`). Depth is capped at
  128 (`TAPROOT_CONTROL_MAX_NODE_COUNT`, `core:src/script/interpreter.h:246`): `tr() supports at most %i nesting
  levels` (`core:src/script/descriptor.cpp:2587`). Other `tr` errors: `tr: expected ',', got '%c'`, `tr(): expected '}' after script
  expression`, `tr(): expected ',' after script expression`, `tr(): expected ')' after script expression`,
  `tr(): Multipath subscripts have mismatched lengths`, `tr(): Multipath internal key mismatches multipath
  subscripts lengths` (`core:src/script/descriptor.cpp:2560-2660`). The printer emits `{A,B}` recursively
  (`core:src/script/descriptor.cpp:1553-1587`).
- **Miniscript.** Whatever is no descriptor function is parsed as miniscript, in every context: outside of `wsh` as a
  tapscript. The first of these answers: the error of a key in it, with nothing in front; `Miniscript expressions can only
  be used in wsh or tr.`; `<sub> is invalid`, `... is not sane` with one of the suffixes `: malleable witnesses exist`,
  `: witnesses without signature exist` (of the whole expression only), `: contains mixes of timelocks expressed in
  blocks and seconds`, `: contains duplicate public keys`, `: needs witnesses that may exceed resource limits`, or with
  none (an expression whose type is not for the top); `... is not satisfiable`; `Miniscript: Multipath derivation paths
  have mismatched lengths`. `<sub>` is the innermost expression that is not sane, the first from the left, else the whole;
  it is printed with public keys and the first of multipath ones. A text that is no miniscript: `A function is needed
  within P2SH`, the same with `P2WSH`, else `'<text>' is not a valid descriptor function`
  (`core:src/script/descriptor.cpp:2714-2796`).
- **Duplicate keys.** Of each key the public key at position 0 of the first multipath branch is compared, derived with the
  private keys of the text; a key that cannot be derived is compared by its PUBLIC text, so that `/1h` and `/1'` are two
  keys (`core:src/script/descriptor.cpp:2287-2302`). A tapscript key is compared with the first byte that the script does
  not have: `pk(02<x>)` and `pk(<x>)` are duplicates, `pk(03<x>)` and `pk(<x>)` are not.
- **Miniscript warnings.** A parsed miniscript records warnings, not errors, for `older()` values above the 16-bit
  mask: `time-based relative locktime: older(%u) > (65535 * 512) seconds is unsafe` and `height-based relative
  locktime: older(%u) > 65535 blocks is unsafe` (`core:src/script/descriptor.cpp:1733-1746`). `importdescriptors` appends these to
  the per-request `warnings` (`core:src/wallet/rpc/backup.cpp:248-250`).
- **Tokenizer.** `Const`, `Func` and `Expr` live in `core:src/script/parsing.cpp:13-48`.

### 1.2 Key expressions

A KEY is an optional origin `[<fpr><path>]` followed by a hex public key, a WIF private key, or an extended key with
an optional path and wildcard (`core:doc/descriptors.md:74-92`). Inside `tr`, `musig(KEY,...)` is also a key.

| Rule | Error text (verbatim) | Source |
|---|---|---|
| empty key | `No key provided` | `core:src/script/descriptor.cpp:1966-2042` |
| whitespace in key | `Key '%s' is invalid due to whitespace` | `core:src/script/descriptor.cpp:1977` |
| hybrid pubkey | `Hybrid public keys are not allowed` | `core:src/script/descriptor.cpp:1985` |
| uncompressed key outside TOP and P2SH (hex or WIF) | `Uncompressed keys are not allowed` | `descriptor.cpp:1994, 2019` |
| bad hex pubkey | `Pubkey '%s' is invalid` | `core:src/script/descriptor.cpp:1966-2042` |
| 32-byte x-only key outside P2TR, or anything unparseable | `key '%s' is not valid` | `core:src/script/descriptor.cpp:1966-2042` |
| more than one `]` | `Multiple ']' characters found for a single pubkey` | `core:src/script/descriptor.cpp:2046-2233` |
| origin does not start with `[` | `Key origin start '[ character expected but not found, got '%c' instead` | same |
| fingerprint length | `Fingerprint is not 4 bytes (%u characters instead of 8 characters)` | `core:src/script/descriptor.cpp:2210` |
| fingerprint not hex | `Fingerprint '%s' is not hex` | `core:src/script/descriptor.cpp:2046-2233` |
| path element syntax | `Key path value '%s' is not valid`, `... is not a valid uint32`, `Key path value %u is out of range` | `core:src/util/bip32.cpp:17-39` |
| multipath in an origin or a second multipath | `Key path value '%s' specifies multipath in a section where multipath is not allowed`, `Multiple multipath key path specifiers found` | `core:src/script/descriptor.cpp:1895`, `1866-1943` |
| multipath arity / duplicates | `Multipath key path specifiers must have at least two items`, `Duplicated key path value %u in multipath specifier` | `core:src/script/descriptor.cpp:1866-1943` |

- **Hardened markers.** A path element ends in `'` or `h` (`core:src/util/bip32.cpp:17-39`). A wildcard is `*`,
  `*'` or `*h` (`core:src/script/descriptor.cpp:1951-1963`).
- **Multipath.** `<a;b;...>` may appear once, after the extended key and not in the origin. A multipath descriptor
  parses into several descriptors; all keys must have the same arity (`core:src/script/descriptor.cpp:1866-1943`, `2994-3009`).
- **musig().** Allowed only inside `tr()`/`rawtr()`: `musig() is only allowed in tr() and rawtr()`
  (`core:src/script/descriptor.cpp:2056`). It cannot have both ranged participants and its own derivation, and it cannot have
  hardened derivation (`core:src/script/descriptor.cpp:666-671`). Participants are sorted before aggregation. With a derivation path,
  a synthetic xpub is built from the aggregate (`core:src/script/descriptor.cpp:688-701`). Its error strings are in
  `core:src/script/descriptor.cpp:2046-2233`: `Too many ')' in musig() expression`, `Invalid musig() expression`, `musig(): expected
  ',', got '%c'`, `musig(): Must contain key expressions`, `musig(): derivation requires all participants to be
  xpubs or xprvs`, `musig(): Cannot have ranged participant keys if musig() also has derivation`, `musig(): Cannot
  have hardened child derivation`, `musig(): cannot have hardened derivation steps`, `musig(): Cannot have multipath
  participant keys if musig() is also multipath`, `musig(): Multipath derivation paths have mismatched lengths`.
  The `musig()` expression takes its own key-expression index (`core:src/script/descriptor.cpp:2189`). Private-key status needs every
  participant (`core:src/script/descriptor.cpp:806-809`).
- **The apostrophe flag is per key expression, and the last hardened marker wins.** `ParsePubkey` keeps one `bool
  apostrophe` for the whole key expression (`core:src/script/descriptor.cpp:2199`). The origin path is parsed first
  (`core:src/script/descriptor.cpp:2224`), then the wildcard (`core:src/script/descriptor.cpp:2031`, which sets the flag only for `*'`/`*h`,
  `1958`), then the key path (`core:src/script/descriptor.cpp:2032`). `ParseKeyPath` overwrites the flag on every hardened element
  (`apostrophe = elem.back() == '\'';`, `core:src/script/descriptor.cpp:1876`). Both the BIP32 provider and the origin provider are
  built after all three, so they share the final value (`core:src/script/descriptor.cpp:2038`, `2230`).

### 1.3 Checksum

`<desc>#<cs>`, where the checksum is 8 characters. Source: `DescriptorChecksum` (`core:src/script/descriptor.cpp:124-169`) over
`PolyMod` (`core:src/script/descriptor.cpp:112-122`), and `core:doc/descriptors.md:288-303`.

- `INPUT_CHARSET` is three groups of 32 characters:
  ``0123456789()[],'/*abcdefgh@:$%{}``, ``IJKLMNOPQRSTUVWXYZ&+-.;<=>?!^_|~``, ``ijklmnopqrstuvwxyzABCDEFGH`#"\ ``
  (`core:src/script/descriptor.cpp:124-169`). `CHECKSUM_CHARSET` is `qpzry9x8gf2tvdw0s3jn54khce6mua7l`.
- The algorithm: `c = 1`. For each character with charset position `pos`, `c = PolyMod(c, pos & 31)` and
  `cls = cls*3 + (pos >> 5)`. After every third character, `c = PolyMod(c, cls)`. Flush the remainder, run 8 rounds
  of `PolyMod(c, 0)`, then `c ^= 1`. Output 8 groups of 5 bits, most significant first. A character outside the
  charset makes the function return the empty string (`core:src/script/descriptor.cpp:124-169`). The generator constants are
  `0xf5dee51989, 0xa9fdca3312, 0x1bab10e32d, 0x3706b1677a, 0x644d626ffd` (`core:src/script/descriptor.cpp:112-122`).
- `CheckChecksum` errors (`core:src/script/descriptor.cpp:2961-2992`): `Multiple '#' symbols` (2965), `Missing checksum` (2969,
  only when required), `Expected 8 character checksum, not %u characters` (2974), `Invalid characters in payload`
  (2980), `Provided checksum '%s' does not match computed checksum '%s'` (2985).
- **Where it is required.** `importdescriptors` (`core:src/wallet/rpc/backup.cpp:164`), `deriveaddresses`
  (`core:src/rpc/output_script.cpp:233-350`), and the DB load path (`core:src/wallet/walletutil.h:121`) parse with
  `require_checksum = true`. `getdescriptorinfo` does not (`core:src/rpc/output_script.cpp:175-231`). Every descriptor Core prints
  carries a checksum (`core:doc/descriptors.md:288-303`; `core:src/script/descriptor.cpp:998-1024` add it to every form).

### 1.4 String forms: which one each RPC and the DB uses

This is the fact most likely to break Core compatibility. Core can print one descriptor five ways
(`DescriptorImpl::StringType`, `core:src/script/descriptor.cpp:891-898`). Each output path uses exactly one of them.

The hardened marker per form is decided here (`core:src/script/descriptor.cpp:254-271`):

```cpp
    static bool DetermineApostropheUse(StringType type, bool normalized, bool public_apostrophe)
    {
        bool use_apostrophe{false};
        switch (type) {
        case StringType::COMPAT:
            // COMPAT always uses apostrophe to stay compatible with previous versions
            use_apostrophe = true;
            break;
        case StringType::CANONICAL:
            // CANONICAL always uses h
            use_apostrophe = false;
            break;
        case StringType::PUBLIC:
            use_apostrophe = !normalized && public_apostrophe;
            break;
        } // no default case, so the compiler can warn about missing cases
        return use_apostrophe;
    }
```

**The DB stores PUBLIC.** The wallet descriptor record writes `ToString()` with no argument, which is PUBLIC with
the checksum (`core:src/wallet/walletutil.h:104-109`):

```cpp
    template <typename Stream>
    void Serialize(Stream& s) const
    {
        std::string descriptor_str = descriptor->ToString();
        s << descriptor_str << creation_time << next_index << range_start << range_end;
    }
```

**The ScriptPubKeyMan id is sha256 of COMPAT, checksum included** (`core:src/script/descriptor.cpp:3025-3031`; the id is assigned in
`core:src/wallet/scriptpubkeyman.h:326-331`):

```cpp
uint256 CompatDescriptorHash(const Descriptor& desc)
{
    std::string desc_str = desc.ToString(/*compat_format=*/true);
    uint256 id;
    CSHA256().Write((unsigned char*)desc_str.data(), desc_str.size()).Finalize(id.begin());
    return id;
}
```

Inside miniscript, COMPAT keeps PUBLIC keys on purpose (`core:src/script/descriptor.cpp:1693-1699`):

```cpp
        case DescriptorImpl::StringType::COMPAT:
            // For backwards compatibility, we do not pass StringType::COMPAT.
            // Prior to 31.0, COMPAT was not provided, so PUBLIC was in use. From this string,
            // DescriptorSPKM IDs were computed from this string, so the incorrect behavior
            // must be preserved for wallets with Miniscript descriptors to be loaded
            ret = m_pubkeys[key]->ToString(PubkeyProvider::StringType::PUBLIC);
```

**Import matching uses sha256 of CANONICAL** (`core:src/wallet/walletutil.cpp:100-113`), and an update keeps the
original object, so the stored string and the id never change (`core:src/wallet/walletutil.h:140-144`, `core:src/wallet/walletutil.cpp:88-98`):

```cpp
uint256 WalletDescriptor::GetCanonicalHash() const
{
    if (!m_canonical_hash) {
        m_canonical_hash.emplace();
        std::string canonical = descriptor->ToCanonicalString();
        CSHA256().Write((unsigned char*)canonical.data(), canonical.size()).Finalize(m_canonical_hash->begin());
    }
    return *m_canonical_hash;
}
```

**Wallet-owned descriptors are shown NORMALIZED** (`core:src/wallet/scriptpubkeyman.cpp:1571-1586`):

```cpp
    if (priv) {
        // For the private version, always return the master key to avoid
        // exposing child private keys. ...
        return m_wallet_descriptor.descriptor->ToPrivateString(provider, out);
    }

    return m_wallet_descriptor.descriptor->ToNormalizedString(provider, out, &m_wallet_descriptor.cache);
```

and `parent_descs` uses NORMALIZED with a dummy provider and the cache (`core:src/wallet/rpc/util.cpp:112-122`).

| Form | Call | Hardened marker | Key rendering | Used by (with source) |
|---|---|---|---|---|
| PUBLIC | `ToString()` (`core:src/script/descriptor.cpp:998-1003`) | as parsed: the per-key flag of section 1.2 | xpub at the parsed root, parsed path; private keys replaced by public | the DB record (`core:src/wallet/walletutil.h:107`); `getdescriptorinfo.descriptor` (`core:src/rpc/output_script.cpp:175-231`); inferred `desc` fields: `getaddressinfo.desc` (`core:src/wallet/rpc/addresses.cpp:413-560`), `listunspent.desc` (`core:src/wallet/rpc/coins.cpp:676-685`), `scriptPubKey.desc` (`core:src/core_io.cpp:417`), `createmultisig.descriptor` (`core:src/rpc/output_script.cpp:98-173`); the external-signer `displayaddress --desc` argument (`core:src/wallet/external_signer_scriptpubkeyman.cpp:72`) |
| COMPAT | `ToString(true)` | always `'`, except PUBLIC inside miniscript | as PUBLIC | only hashed: the SPKM id (`core:src/script/descriptor.cpp:3025-3031`) |
| CANONICAL | `ToCanonicalString()` (`core:src/script/descriptor.cpp:1005-1010`) | always `h` | as PUBLIC | only hashed: equivalence on import (`core:src/wallet/walletutil.cpp:100-113`) and `GetDescriptorScriptPubKeyMan` (`core:src/wallet/wallet.cpp:3789-3801`) |
| NORMALIZED | `ToNormalizedString(provider, out, cache)` (`core:src/script/descriptor.cpp:1019-1024`) | always `h` | xpub moved to the last hardened step, origin `[<root fpr>/<path to that step>]`, remaining path and wildcard after it; needs the cache or the private key (`core:src/script/descriptor.cpp:557-612`) | `listdescriptors` with `private=false` (`core:src/wallet/export.cpp:18-45`), `getaddressinfo.parent_desc` (`core:src/wallet/rpc/addresses.cpp:413-560`), `parent_descs` in `listunspent`/`listtransactions` (`rpc/util.cpp:112-122`), `gethdkeys` (`core:src/wallet/rpc/wallet.cpp:653-739`), `createwalletdescriptor.descs` (`core:src/wallet/rpc/wallet.cpp:741-836`), `exportwatchonlywallet` (`core:src/wallet/export.cpp:47-195`) |
| PRIVATE | `ToPrivateString(provider, out)` (`core:src/script/descriptor.cpp:1012-1017`) | as parsed (`m_apostrophe`, `core:src/script/descriptor.cpp:543-556`) | xprv/WIF where known, else public | `listdescriptors` with `private=true` (`core:src/wallet/export.cpp:18-45`) |

Details the printer must reproduce:

- An inferred descriptor's origin is built with `apostrophe=false` (`core:src/script/descriptor.cpp:2248`, `2259`), so every
  inferred `desc` prints `h`.
- A bare hex key's origin is its own key-id fingerprint (`core:src/script/descriptor.cpp:370-375`). An x-only key prints without its
  first byte (`core:src/script/descriptor.cpp:380`).
- For a hardened-ranged key, NORMALIZED is PUBLIC with `h` (`core:src/script/descriptor.cpp:557-612`). A key with no hardened step
  normalizes to PUBLIC unchanged (same lines). When the inner key already has an origin, the origin prefix is merged
  by stripping its leading 9 characters (`core:src/script/descriptor.cpp:318-332`).
- `getdescriptorinfo` returns `descriptor` as PUBLIC of the first parsed descriptor and `multipath_expansion` for
  multipath input. Its `checksum` is computed over the **input string as typed**, not over the returned descriptor
  (`core:src/rpc/output_script.cpp:175-231`). With `'` input, `checksum` is therefore not the checksum of an `h` form.
- `FormatHDKeypath` defaults to `h` (`core:src/util/bip32.h:37`, `core:src/util/bip32.cpp:62-70`). `WriteHDKeypath` prefixes `m`
  (`core:src/util/bip32.cpp:72-75`). `getaddressinfo.hdkeypath` passes `apostrophe=!desc_spk_man`, so descriptor wallets print
  `m/84h/...` (`core:src/wallet/rpc/addresses.cpp:413-560`).
- `MuSigPubkeyProvider` builds its aggregate BIP32 provider with `apostrophe=false` (`core:src/script/descriptor.cpp:698`).

### 1.5 Expansion and caches

- `DescriptorCache` holds three maps: derived xpubs (key-expression index, then position), parent xpubs, and
  last-hardened xpubs (`core:src/script/descriptor.h:29-89`; implementation `core:src/script/descriptor.cpp:3033-3129`).
  `MergeAndDiff` throws `MergeAndDiff: New cached parent xpub does not match already cached parent xpub` and the same
  text for derived and last hardened xpubs (the name is `__func__`, `core:src/script/descriptor.cpp:3075-3114`).
- `BIP32PubkeyProvider::GetPubKey` (`core:src/script/descriptor.cpp:469-528`) has three branches. With a read cache, it uses the
  derived entry; a hardened-ranged key with no entry returns nothing; otherwise it derives from the cached parent.
  With a hardened step, it derives from the xprv and records the last hardened xpub. Otherwise it derives publicly.
  The write cache stores the parent xpub (plus the last hardened xpub when valid) for anything not hardened-ranged,
  and the derived xpub at the position for hardened-ranged keys with a non-empty path (`core:src/script/descriptor.cpp:514-525`).
- `CanSelfExpand` is `!IsHardened` for BIP32 keys (`core:src/script/descriptor.cpp:634`) and true for constant keys (`414`).
  `Expand` passes no read cache (`core:src/script/descriptor.cpp:1052`). `ExpandFromCache` uses a dummy signing provider plus the
  cache (`core:src/script/descriptor.cpp:1057-1060`).
- New wallets carry the `LAST_HARDENED_XPUB_CACHED` flag (`core:src/wallet/wallet.cpp:3133-3186`). Older caches are
  upgraded on unlock (`wallet.cpp:626-645` calls `UpgradeDescriptorCache`, `core:src/wallet/scriptpubkeyman.cpp:1588-1615`).
- On load, `Error: Unable to expand wallet descriptor from cache` and `Already loaded script at index` are fatal
  (`core:src/wallet/scriptpubkeyman.cpp:1496-1527`). A multipath descriptor in the DB is refused: `Can't load a multipath descriptor
  from databases` (`core:src/wallet/walletutil.h:125-127`).

### 1.6 Inference

`InferDescriptor(script, provider)` (`core:src/script/descriptor.cpp:3020-3023`, `InferScript` at `2814-2955`) tries, in order:
P2TR `pk` (x-only) then `multi_a`; PUBKEY → `pk`; PUBKEYHASH → `pkh` when the key is known; WITNESS_V0_KEYHASH →
`wpkh`; MULTISIG → `multi`; SCRIPTHASH → `sh(<inferred>)`; WITNESS_V0_SCRIPTHASH → `wsh(<inferred>)`; TAPROOT →
`tr` with the tree when spend data is known, else `rawtr`; miniscript in P2WSH/P2TR when sane, also one that is never
satisfied (`wsh(0)`, which does not parse); and at TOP only, `addr()` and then `raw()` (`core:src/script/descriptor.h:245`). It is used for every per-address `desc` field (table above), for
input size estimation (`core:src/wallet/spend.cpp:92-123`), and for `walletdisplayaddress`
(`core:src/wallet/external_signer_scriptpubkeyman.cpp:65-85`).

### 1.7 Requirements

| Id | Requirement | Verified by |
|---|---|---|
| WK-101 | The parser MUST accept exactly the functions, contexts and key forms of 1.1 and 1.2, and MUST reject everything else with Core's error text. | `test/functional/rpc_getdescriptorinfo.py`, `src/test/descriptor_tests.cpp`, differential |
| WK-102 | The parser MUST keep one hardened-marker flag per key expression, set by the last hardened element in the order origin, wildcard, key path (1.2). | probe:apostrophe-mixed |
| WK-103 | The checksum MUST be the PolyMod of 1.3. `importdescriptors`, `deriveaddresses` and DB load MUST require it; `getdescriptorinfo` MUST NOT. | `test/functional/rpc_deriveaddresses.py`, `src/test/descriptor_tests.cpp`, probe:checksum-charset |
| WK-104 | The wallet MUST write the PUBLIC form with checksum into the descriptor record, and MUST compute the SPKM id as sha256 of the COMPAT form with checksum, with PUBLIC keys inside miniscript. | probe:db-string-form, probe:compat-id |
| WK-105 | Import matching MUST compare sha256 of CANONICAL. A matching import MUST keep the stored descriptor object, so the stored string and the id do not change. | `test/functional/wallet_importdescriptors.py`, probe:apostrophe-mixed |
| WK-106 | Every RPC field MUST use the form in the 1.4 table: PUBLIC for inferred and `getdescriptorinfo` output, NORMALIZED for wallet-owned descriptors, PRIVATE for `listdescriptors true`. | `test/functional/wallet_listdescriptors.py`, `wallet_gethdkeys.py`, `rpc_getdescriptorinfo.py`, differential |
| WK-107 | `getdescriptorinfo.checksum` MUST be the checksum of the input string as given. | probe:getdescriptorinfo-checksum |
| WK-108 | Inferred origins MUST print `h` (inference never sets the apostrophe flag). | `test/functional/wallet_listdescriptors.py`, differential |
| WK-109 | The cache MUST hold the three maps of 1.5. Expansion MUST follow Core's three-branch rule, so that hardened derivation works locked from cache and `MergeAndDiff` conflicts fail with Core's text. | `src/wallet/test/walletload_tests.cpp`, probe:locked-topup |
| WK-110 | Inference MUST follow the order of 1.6. | `test/functional/wallet_listdescriptors.py`, `wallet_miniscript.py`, differential |
| WK-111 | Miniscript `older()` warnings MUST be carried as warnings, with Core's text. | `test/functional/wallet_miniscript.py` |

---

## 2. What rust-miniscript 12.3.8 and rust-bitcoin 0.32 can and cannot do

| Need | Crate behaviour | Source | Consequence |
|---|---|---|---|
| Top-level functions | `Descriptor::from_tree` knows `pkh`, `wpkh`, `sh`, `wsh`, `tr`, and sends everything else to `Bare` | `crate:miniscript-12.3.8/src/descriptor/mod.rs:925-934` | No `combo`, `addr`, `raw`, `rawtr`, `unused`. `Bare` accepts top-level miniscript, which Core refuses (`core:src/script/descriptor.cpp:2725`). |
| `sortedmulti_a` | absent (no occurrence in the crate) | grep of `crate:miniscript-12.3.8/src` | Our parser builds it. `multi_a` exists only as a miniscript fragment (`crate:miniscript-12.3.8/src/miniscript/astelem.rs:311`). |
| `musig()` | absent; only a comment mentions it | `crate:miniscript-12.3.8/src/expression/mod.rs:48` | Our parser builds it, with BIP 328/390 aggregation. |
| Hardened marker on output | path elements print through `ChildNumber`'s non-alternate `Display`, which is `'`; the hardened wildcard always prints `*h` | `crate:miniscript-12.3.8/src/descriptor/key.rs:385-390`, `133-134`, `286-287`; `crate:bitcoin-0.32.102/src/bip32.rs:210-221` | The crate's printer matches none of Core's PUBLIC (as parsed), CANONICAL (`h`) or COMPAT (`'`, including `*'`) forms when a key has a hardened step. |
| Hardened marker on input | accepts both `'` and `h` and forgets which | `crate:bitcoin-0.32.102/src/bip32.rs:223-236` | The per-key flag of WK-102 has to come from our own tokenizer. |
| Checksum | same generator constants; checksum optional on parse; rejects bytes below 20 or above 127 with its own error | `crate:miniscript-12.3.8/src/descriptor/checksum.rs:141`, `41-55` | Usable as a cross-check only. The "required" rule and Core's error strings are ours. |
| Multipath keys | `MultiXPub` and `MultiXPrv`, printed as `/<a;b>` | `crate:miniscript-12.3.8/src/descriptor/key.rs:25-38`, `395-410` | Usable. Core's arity and placement errors are still ours. |
| Limits | `MAX_PUBKEYS_PER_MULTISIG = 20`; `MAX_PUBKEYS_IN_CHECKSIGADD` is block weight / 32 | `crate:miniscript-12.3.8/src/miniscript/limits.rs:35-37` | Core caps the `multi_a` descriptor at 999 (`core:src/script/script.h:38`). Our parser enforces 999. |
| Miniscript type system, sanity, satisfaction | present | `crate:miniscript-12.3.8/src/miniscript/` | Not used: it needs `bitcoin` 0.32, and its verdicts and spelling were never compared with Core's. `rbw-miniscript` is a port of Core's (step S29). |
| PSBT | `bitcoin::psbt` rejects every version but 0: `PSBT versions greater than 0 are not supported` | `crate:bitcoin-0.32.102/src/psbt/map/global.rs:163-168` | Own module (section 7). |
| Message signing | `signed_msg_hash` equals Core's `MessageHash`; `MessageSignature::from_slice` rejects a header byte below 27 | `crate:bitcoin-0.32.102/src/sign_message.rs:19`, `204-211`, `116-129` | Core accepts any header byte (`core:src/pubkey.cpp:300-318`), so verification is ours (6.5). |
| Low-R ECDSA | `sign_ecdsa_low_r` is Core's grind; `sign_ecdsa_grind_r` is a different criterion | `crate:secp256k1-0.29.1/src/ecdsa/mod.rs:293-357` | 6.1. |
| Transactions without inputs | written with the marker and flag even without witnesses; a flag of 0 after no inputs is refused | `crate:bitcoin-0.32.103/src/blockdata/transaction.rs:1139-1146`, `1654-1695` | Core writes them plainly and reads that flag as a transaction without outputs (`core:src/primitives/transaction.h:201-269`): the bytes and wtxid differ, the txid does not. |
| Legacy signature hash | the script code is written as given: no `OP_CODESEPARATOR` is removed | `crate:bitcoin-0.32.103/src/crypto/sighash.rs:1024-1027` | Core removes them, and stops at an opcode it cannot read (`core:src/script/interpreter.cpp:1282-1302`). |
| BIP143 hash types | the six defined types only | `crate:bitcoin-0.32.103/src/crypto/sighash.rs:782-789` | Core hashes any 32 bits (`core:src/script/interpreter.cpp:1609-1687`). |
| Taproot leaf version 0x50 | refused | `crate:bitcoin-0.32.103/src/taproot/mod.rs:1236-1249` | Core's `TaprootBuilder` takes any even version (`core:src/script/signingprovider.cpp:439-450`). |
| Base58 | white space before and after is refused | `crate:base58ck-0.1.101/src/lib.rs:65-96` | Core skips it (`core:src/base58.cpp:40-87`). |
| Extended keys | a master key with a parent fingerprint or child number is read; so is a private key whose byte before the key is not 0 | `crate:bitcoin-0.32.103/src/bip32.rs:659-685`, `791-817` | Core refuses both (`core:src/pubkey.cpp:394-401`, `core:src/key.cpp:414-421`). |
| Message hash | `signed_msg_hash` takes text | `crate:bitcoin-0.32.103/src/sign_message.rs:204` | Core hashes any bytes (`core:src/common/signmessage.cpp:73-79`). |

The rows for `bitcoin` 0.32.103 were found by `conformance/differential/rust-bitcoin/`, which compares our transactions,
signature hashes, taproot trees, addresses, BIP32, message signing and PSBT v0 with that crate's, and leaves out each
case of this table (its KNOWN list). The crate is a reference there only: no binary of the wallet links it.

**Boundary.** We write and own the Core-grammar tokenizer, parser and printer: every descriptor function, both
contexts tables, key expressions (origin, paths, the per-key hardened flag, multipath, `musig()`, x-only, WIF), the
checksum, all five string forms, `DescriptorCache`, expansion, inference, and the size metadata
(`ScriptSize`, `MaxSatisfactionWeight`, `MaxSatisfactionElems`). What sits inside a `wsh()` or `tr()` leaf is
`rbw-miniscript`, a port of `core:src/script/miniscript.h` and `core:src/script/miniscript.cpp` over the key type: fragment
typing, the sanity checks, sizes and limits, text and script both ways, and satisfaction. A key of it is a number in
`rbw-descriptor`, which of the descriptor's keys it is, as in Core. Transactions,
scripts, addresses, BIP32, signature hashes and message verification are in `rbw-keys`, PSBT is in `rbw-psbt`, and
`secp256k1` 0.33.1 is used for all curve operations (`03` WE-001).

| Id | Requirement | Verified by |
|---|---|---|
| WK-201 | Descriptor text, miniscript included, MUST be parsed and printed only by our own code. | probe:apostrophe-mixed, differential |
| WK-202 | Our parser MUST reject top-level miniscript (`Bare`) with `Miniscript expressions can only be used in wsh or tr.` | `src/test/descriptor_tests.cpp`, differential |
| WK-203 | The `multi_a`/`sortedmulti_a` descriptor MUST be capped at 999 keys, whatever the crate allows. | `src/test/descriptor_tests.cpp` |
| WK-204 | Miniscript sanity verdicts and satisfactions SHOULD be cross-checked against Core over Core's own miniscript vectors before release. | `src/test/miniscript_tests.cpp`, `test/functional/wallet_miniscript.py`, differential |

---

## 3. The descriptor wallet key model

### 3.1 Flags

| Flag | Bit | Meaning | Source |
|---|---|---|---|
| `AVOID_REUSE` | 1<<0 | track clean and dirty coins | `core:src/wallet/walletutil.h:21` |
| `KEY_ORIGIN_METADATA` | 1<<1 | legacy metadata upgraded | `core:src/wallet/walletutil.h:24` |
| `LAST_HARDENED_XPUB_CACHED` | 1<<2 | cache holds last-hardened xpubs | `core:src/wallet/walletutil.h:27` |
| `DISABLE_PRIVATE_KEYS` | 1<<32 | no private keys ever | `core:src/wallet/walletutil.h:30` |
| `BLANK_WALLET` | 1<<33 | no automatic descriptor generation | `core:src/wallet/walletutil.h:32-50` |
| `DESCRIPTORS` | 1<<34 | descriptor wallet | `core:src/wallet/walletutil.h:53` |
| `EXTERNAL_SIGNER` | 1<<35 | signs through `-signer` | `core:src/wallet/walletutil.h:56` |

An unknown flag above bit 31 blocks opening; an unknown flag at or below bit 31 is tolerated (`core:src/wallet/walletutil.h:16-17`).
`getwalletinfo.flags` names unknown bits `unknown_flag_%u` (`core:src/wallet/rpc/wallet.cpp:43-142`). For descriptor
wallets the BLANK flag is not cleared by imports (`core:src/wallet/walletutil.h:39-45`); generation of an own or signer descriptor set
does clear it (`core:src/wallet/scriptpubkeyman.cpp:868-895`, `core:src/wallet/external_signer_scriptpubkeyman.cpp:50`).

### 3.2 createwallet

Arguments: `wallet_name`, `disable_private_keys`, `blank`, `passphrase`, `avoid_reuse`, `descriptors` (default true),
`load_on_startup`, `external_signer` (`core:src/wallet/rpc/wallet.cpp:355-441`).

| Condition | Result | Source |
|---|---|---|
| `descriptors=false` | -4 `descriptors argument must be set to "true"; it is no longer possible to create a legacy wallet.` | `core:src/wallet/rpc/wallet.cpp:412-414` |
| `external_signer=true`, built without signer support | -4 `Compiled without external signing support (required for external signing)` | `core:src/wallet/rpc/wallet.cpp:415-421` |
| `passphrase=""` | warning `Empty string given as passphrase, wallet will not be encrypted.` | `core:src/wallet/rpc/wallet.cpp:400-405` |
| empty name | -8 `Wallet name cannot be empty` (status `FAILED_NEW_UNNAMED`) | `wallet.cpp:387-455`; mapping `core:src/wallet/rpc/util.cpp:124-154` |
| `external_signer` without `disable_private_keys` | -4 `Private keys must be disabled when using an external signer` | `wallet.cpp:406-410` |
| passphrase with `disable_private_keys` | -4 `Passphrase provided but private keys are disabled. A passphrase is only used to encrypt private keys, so cannot be used for wallets with private keys disabled.` | `wallet.cpp:413-417` |
| encryption at birth fails | -16 `Error: Wallet created but failed to encrypt.` | `wallet.cpp:436-443` |
| success | `{name, warnings?}` (`warnings` only when non-empty) | `core:src/wallet/rpc/wallet.cpp:434-438`; `core:src/rpc/util.cpp:1407-1417` |

Creation sets `LAST_HARDENED_XPUB_CACHED` and calls `SetupWalletGeneration` unless born encrypted, then tops up
(`wallet.cpp:3133-3186`). `SetupWalletGeneration` does nothing for a blank or private-key-disabled wallet unless it is
an external-signer wallet (`wallet.cpp:3726-3736`). A born-encrypted wallet generates its keys inside
`EncryptWallet`, after the master key exists, and ends locked (`wallet.cpp:850-923`). Loading a wallet with
`DISABLE_PRIVATE_KEYS` that still holds keys warns `Warning: Private keys detected in wallet {%s} with disabled
private keys` (`wallet.cpp:3207-3214`).

### 3.3 The default descriptor set

`SetupOwnDescriptorScriptPubKeyMans` makes one random seed (`SetSeed`) and, for `internal` false then true and for
the output types LEGACY, P2SH_SEGWIT, BECH32, BECH32M in that order, one descriptor each: eight descriptors, one
master key (`wallet.cpp:3650-3674`; order `core:src/outputtype.h:26-31`).

`GenerateWalletDescriptor` builds the string (`core:src/wallet/walletutil.cpp:35-86`):

| Type | String (placeholders) |
|---|---|
| LEGACY | `pkh(<xpub>/44h/<c>h/0h/<i>/*)` |
| P2SH_SEGWIT | `sh(wpkh(<xpub>/49h/<c>h/0h/<i>/*))` |
| BECH32 | `wpkh(<xpub>/84h/<c>h/0h/<i>/*)` |
| BECH32M | `tr(<xpub>/86h/<c>h/0h/<i>/*)` |

`<c>` is `1` on test chains and `0` on mainnet. `<i>` is `0` external and `1` internal. The master xpub carries no
origin brackets, the markers are `h`, and `creation_time` is the current time (`core:src/wallet/walletutil.cpp:37-84`).
`GenerateNewSingleSig` stores the master key, writes the descriptor, tops up and clears BLANK
(`core:src/wallet/scriptpubkeyman.cpp:868-895`). A locked wallet cannot do this: `Wallet is locked, cannot setup new descriptors`
(`wallet.cpp:3636-3648`).

### 3.4 Active descriptors and lookup

- One active SPKM per (output type, internal) pair (`wallet.cpp:3738-3787`). `IsInternalScriptPubKeyMan` is at
  `wallet.cpp:3803-3820`.
- `AddWalletDescriptor` updates a canonically equal descriptor or creates a new one. Labels are set only for
  non-range descriptors that have scripts. Failures: `Could not generate scriptPubKeys (cache is empty)`, `Unable to
  write descriptor cache` (`wallet.cpp:3822-3874`).
- `IsHDEnabled` is `IsRange` (`core:src/wallet/scriptpubkeyman.cpp:1231`). `CanGetAddresses` is `IsSingleType && IsRange &&
  (HavePrivateKeys || next < end || CanSelfExpand)` (`core:src/wallet/scriptpubkeyman.cpp:1237-1245`).

### 3.5 HD-key RPCs

| RPC | Shape | Unlock | Errors (code, text) | Source |
|---|---|---|---|---|
| `gethdkeys` | `options{active_only=false, private=false}` → `[{xpub, has_private, xprv?, descriptors:[{desc, active}]}]`; `desc` is NORMALIZED | only when `private` | | `core:src/wallet/rpc/wallet.cpp:653-739`, `690-696` |
| `createwalletdescriptor` | `type`, `options{internal?, hdkey?}` → `{descs:[NORMALIZED]}`; without `internal`, both are made | always (`789`) | -5 `Unknown address type '%s'`; -5 `Unable to determine which HD key to use from active descriptors. Please specify with 'hdkey'`; -5 `Unable to parse HD key. Please provide a valid xpub`; -5 `Private key for %s is not known`; -4 `Descriptor already exists` | `core:src/wallet/rpc/wallet.cpp:741-836` |
| `addhdkey` | `hdkey?` (an xprv; random when absent) → `{xpub}`; imports `unused(<xprv>)` | always (`864`) | -4 `addhdkey is not available for wallets without private keys`; -5 `Extended public key (xpub) provided, but extended private key (xprv) is required`; -5 `Could not parse HD key`; -4 `HD key already exists`; -4 the import error | `core:src/wallet/rpc/wallet.cpp:838-912` |
| `derivehdkey` | `path`, `options{private=false, hdkey?}` → `{origin:"[<fpr><path with h>]", xpub, xprv?}` | always (`1005`) | -4 `derivehdkey is not available for watch-only wallets`; -8 `Derivation path requires at least one hardened step`; -5 `Unable to parse HD key. Please provide a valid xpub`; -5 `HD key is not used by an active or unused(KEY) descriptor`; -5 `Unable to determine which HD key to use. Please specify with 'hdkey'`; -5 `No active or unused(KEY) descriptor found`; -5 `Unable to determine which HD key to use from active descriptors. Please specify with 'hdkey'`; -5 `Private key for %s is not known`; -8 `Unable to derive HD key at the requested path` | `core:src/wallet/rpc/wallet.cpp:957-1072` |
| `listdescriptors` | `private=false` → `{wallet_name, descriptors:[{desc, timestamp, active, internal?, range?, next?, next_index?}]}`, sorted by descriptor string; `internal` only for active ones; `range` is `[start, end-1]` | only when `private` | -4 `Can't get private descriptor string for watch-only wallets` | `core:src/wallet/rpc/backup.cpp:479-560`, `515-520` |
| `exportwatchonlywallet` | `destination` → `{exported_file}`; copies the cache when the descriptor cannot self-expand | | -4 with the export error | `core:src/wallet/rpc/wallet.cpp:914-955`; `core:src/wallet/export.cpp:47-195` |

`unused(KEY)` has no scripts (`HasScripts` false, `core:src/script/descriptor.cpp:1826-1839`), so it holds a key without producing
addresses. 32.1 added `addhdkey`, `derivehdkey` and `exportwatchonlywallet` (`core:doc/release-notes.md:245-249`,
`315-333`).

### 3.6 importdescriptors

Request fields: `desc` (required), `active` (false), `range`, `next_index`, `timestamp` (required, number or
`"now"`), `internal` (false), `label` (`""`) (`core:src/wallet/rpc/backup.cpp:316-372`). The call needs an unlocked wallet
(`core:src/wallet/rpc/backup.cpp:398`) and fails while a rescan runs: -4 `Wallet is currently rescanning. Abort existing rescan or wait.`
(`core:src/wallet/rpc/backup.cpp:316-380`). Each request is processed in the order below (`core:src/wallet/rpc/backup.cpp:147-314`); the first failing check
ends that request.

| # | Check | Code | Text (verbatim) | Line |
|---|---|---|---|---|
| 1 | `desc` missing | -8 | `Descriptor not found.` | 153-155 |
| 2 | `label` is `*` | -11 | `Invalid label name` | 159 (`rpc/util.cpp:101-110`) |
| 3 | parse with checksum required | -5 | the parser error | 164-167 |
| 4 | `internal` given with a multipath descriptor | -5 | `Cannot have multipath descriptor while also specifying 'internal'` | 169-174 |
| 5 | `range` on an unranged descriptor | -8 | `Range should not be specified for an un-ranged descriptor` | 179-180 |
| 5a | range parse | -8 | `Range should be greater or equal than 0`, `End of range is too high`, `Range is too large`, `Range specified as [begin,end] must not have begin after end`, `Range must be specified as end or as [begin,end]` | `rpc/util.cpp:1314-1342` |
| 5b | ranged, no `range` | warning | `Range not given, using default keypool range` (range becomes `[0, keypool size)`) | 186-190 |
| 6 | `next_index` outside `[start, end)` | -8 | `next_index is out of range` | 194-199 |
| 7 | `active` and unranged | -8 | `Active descriptors must be ranged` | 204-206 |
| 8 | label on multipath | -8 | `Multipath descriptors should not have a label` | 209-211 |
| 9 | label on ranged | -8 | `Ranged descriptors should not have a label` | 214-216 |
| 10 | label with `internal=true` | -8 | `Internal addresses should not have a label` | 220-222 |
| 11 | `active` and not single-type (combo) | -4 | `Combo descriptors cannot be set to active` | 225-227 |
| 12 | private keys into a private-keys-disabled wallet | -4 | `Cannot import private keys to a wallet with private keys disabled` | 230-232 |
| 13 | expansion at index 0 fails | -4 | `Cannot expand descriptor. Probably because of hardened derivations without private keys provided` | 244-246 |
| 13a | descriptor warnings | warning | as in 1.1 | 248-250 |
| 14 | no private keys into a private-keys wallet | -4 | `Cannot import descriptor without private keys to a wallet with private keys enabled` | 254-256 |
| 14a | some private keys missing | warning | `Not all private keys provided. Some wallet functionality may return unexpected errors` | 257-259 |
| 15 | `unused()` into a private-keys-disabled wallet | -4 | `Cannot import unused() to wallet without private keys enabled` | 264-266 |
| 16 | `unused()` whose key is already in the wallet | -4 | `Cannot import an unused() descriptor when its private key is already in the wallet` | 277-279 |
| 17 | add fails | -4 | `Could not add descriptor '%s': %s` (the first `%s` is the request's `desc` as given) | 287-289 |
| 18 | `active` with no output type | warning | `Unknown output type, cannot set descriptor to active.` | 295-296 |

- A two-way multipath descriptor imports its second element as internal (`core:src/wallet/rpc/backup.cpp:236-237`). An inactive import
  with a known output type deactivates any matching active slot (`core:src/wallet/rpc/backup.cpp:300-303`).
- rbw only: a request whose descriptor contains private keys makes the wallet log one line saying a descriptor with
  private keys was imported, naming no descriptor and no key. The reply carries no warning for it: Core's
  `wallet_createwallet.py` and `wallet_importdescriptors.py` assert that `importdescriptors` reports none for a
  private descriptor (`core:src/wallet/rpc/backup.cpp`).
- rbw only: after check 12, each path of the descriptor is written as the text that would be stored, and read again as
  the next load reads it. One that is refused fails the request with -5 `Path %d of %d of the descriptor is no valid
  descriptor of its own, for example because a key is there twice`, and nothing of it is stored. The parser, as Core's,
  looks for a key that is there twice in the first path of `<a;b>` only, so `<0;1>` in one place and `<2;1>` in another
  pass the import. Core then stores the second path, and its next load refuses the whole wallet.
- The per-request result is `{success, error?:{code, message}, warnings?}`, and `warnings` is kept on failure
  (`core:src/wallet/rpc/backup.cpp:307-313`).
- `timestamp`: `"now"` is the tip's median time past; the floor is 1. A non-number gives -3 `Expected number or
  "now" timestamp value for key. got type %s`, and a missing value gives -3 `Missing required timestamp field for
  key` (`core:src/wallet/rpc/backup.cpp:133-145`, `391-405`). This check runs outside the per-request `try`, so it fails the whole call
  after earlier requests were already applied (`core:src/wallet/rpc/backup.cpp:403-407`).
- After the loop, if any request succeeded, the wallet rescans from the lowest timestamp, starting with the tip's
  block time (`core:src/wallet/rpc/backup.cpp:400`, `409-429`). An abort returns -1 `Rescan aborted by user.`. A request whose timestamp
  precedes the scanned range is rewritten to `success:false` with -1 and the `Rescan failed for descriptor with
  timestamp %d. ...` text plus one of three suffixes for pruning, assumeutxo, or corruption (`core:src/wallet/rpc/backup.cpp:431-471`).
- rbw only: when the process ends during that rescan, the call answers -1 `The descriptors were imported, but the wallet
  is closing before their old blocks were read. They are read when it is loaded again.` (`04` CS-012), or with a node
  that has pruned `… Use rescanblockchain when it is loaded again.` Core answers success.

### 3.7 Range updates

A canonically equal import updates the existing descriptor only when the new range contains the current one:
`can only update matching descriptor`, `new range must include current range = [%d,%d]`
(`core:src/wallet/scriptpubkeyman.cpp:1653-1676`). `UpdateWalletDescriptor` then replaces range, next index, creation time and
cache, keeping the descriptor object (`core:src/wallet/scriptpubkeyman.cpp:1617-1634`, `core:src/wallet/walletutil.cpp:88-98`).

### 3.8 Requirements

| Id | Requirement | Verified by |
|---|---|---|
| WK-301 | Flags MUST use the bits of 3.1. Opening MUST fail on an unknown bit above 31 and tolerate an unknown bit at or below 31. | `test/functional/wallet_createwallet.py`, probe:unknown-flag |
| WK-302 | `createwallet` MUST enforce the conditions, codes and texts of 3.2, and MUST return `{name}` plus `warnings` only when there are any. | `test/functional/wallet_createwallet.py`, `wallet_blank.py`, `wallet_disable.py` |
| WK-303 | A new non-blank wallet with private keys MUST get the eight descriptors of 3.3, from one random seed, with Core's string shape. | `test/functional/wallet_hd.py`, `wallet_descriptor.py`, `wallet_address_types.py` |
| WK-304 | A born-encrypted wallet MUST NOT generate its seed before the master key exists, and MUST end creation locked. | `test/functional/wallet_createwallet.py`, `wallet_encryption.py` |
| WK-305 | `gethdkeys`, `createwalletdescriptor`, `addhdkey`, `derivehdkey`, `listdescriptors` and `exportwatchonlywallet` MUST match the shapes, unlock rules, codes and texts of 3.5. | `test/functional/wallet_gethdkeys.py`, `wallet_createwalletdescriptor.py`, `wallet_hd.py`, `wallet_derivehdkey.py`, `wallet_listdescriptors.py`, `wallet_exported_watchonly.py` |
| WK-306 | `importdescriptors` MUST apply the checks of 3.6 in that order, with those codes and texts. It MUST keep warnings on failed requests. | `test/functional/wallet_importdescriptors.py`, probe:import-order |
| WK-307 | A missing or invalid `timestamp` MUST fail the whole call with -3 after earlier requests in the batch were applied, as Core does. | probe:import-timestamp-partial |
| WK-308 | The rescan and the rescan-failure rewrite MUST follow 3.6. | `test/functional/wallet_importdescriptors.py`, `wallet_reorgsrestore.py` |
| WK-309 | Range updates MUST obey 3.7 and MUST keep the stored descriptor string and id. | `test/functional/wallet_importdescriptors.py`, probe:apostrophe-mixed |
| WK-310 | A descriptor whose parse yields private keys MUST make the wallet log one line saying a descriptor with private keys was imported, without naming it. An `importdescriptors` result MUST carry no warning for the private keys. | the unit tests of `rpc::backup`, `tests/rpc.rs`, `test/functional/wallet_createwallet.py`, `wallet_importdescriptors.py` |
| WK-311 | `importdescriptors` MUST NOT store a descriptor whose text the next load refuses (3.6). Stricter than Core. | `rbw-wallet` `a_key_that_is_twice_in_a_later_path` |

---

## 4. Keypool and address issuance

- **Size.** `DEFAULT_KEYPOOL_SIZE` is 1000 (`core:src/wallet/scriptpubkeyman.h:64`). `-keypool` sets
  `m_keypool_size = max(-keypool, 1)` (`core:src/wallet/wallet.cpp:3126`; option at `core:src/wallet/init.cpp:60`).
- **TopUp** (`core:src/wallet/scriptpubkeyman.cpp:1100-1169`). The target is the requested size if positive, else `m_keypool_size`.
  `new_range_end = max(next_index + target, range_end)`, and 1 for an unranged descriptor. Scripts come from the
  cache when possible, else from the keys, writing the cache diff. TopUp fails, for example, when a hardened
  derivation is needed and the wallet is locked. `CWallet::TopUpKeyPool` tops up every active SPKM
  (`wallet.cpp:2630-2638`).
- **Used-address detection** (`core:src/wallet/scriptpubkeyman.cpp:1171-1197`). Seeing a script at index `i` moves `next_index` past
  `i`, logs `Detected a used keypool item at index %d...`, and tops up. If topping up fails, it logs `Topping up
  keypool failed (locked wallet)`.
- **Issuing.** `GetNewDestination` (`core:src/wallet/scriptpubkeyman.cpp:933-970`) fails with `No addresses available` or `Error:
  Keypool ran out, please call keypoolrefill first`. It throws `Types are inconsistent...` on a type mismatch and
  fails with `Error: Cannot extract destination from the generated scriptpubkey`. On success it increments the index
  and writes the descriptor. `GetReservedDestination` hands out `next_index - 1` after incrementing.
  `ReturnDestination` decrements only if that index is still the most recent (`core:src/wallet/scriptpubkeyman.cpp:1033-1049`;
  `ReserveDestination` at `wallet.cpp:2720-2753`).
- **Counts.** `keypoolsize` sums `range_end - next_index` over the active external SPKMs.
  `keypoolsize_hd_internal` is the sum over all active SPKMs minus that (`wallet.cpp:2607-2628`;
  `core:src/wallet/scriptpubkeyman.cpp:1259-1263`; `core:src/wallet/rpc/wallet.cpp:43-142`).
- **Change type** (`wallet.cpp:2296-2355`). An explicit `change_type` wins. If the default address type is legacy,
  change is legacy. Otherwise, when an internal SPKM of the matching type exists, change follows the recipients:
  `tr` → BECH32M, `wpkh` → BECH32, `sh` → P2SH_SEGWIT, `pkh` → LEGACY. Otherwise BECH32M if present, else BECH32,
  else the default address type. The default address type is BECH32 (`core:src/wallet/wallet.h:148`).
  `-addresstype` and `-changetype` fail with `Unknown address type '%s'` / `Unknown change type '%s'`
  (`wallet.cpp:3007-3130`).

| RPC | Behaviour | Source |
|---|---|---|
| `getnewaddress label? address_type?` | -11 for label `*`; -5 `Unknown address type '%s'`; -4 `Error: This wallet has no available keys` when `CanGetAddresses` is false; -12 with the `GetNewDestination` text, including `Error: No %s addresses available.` | `core:src/wallet/rpc/addresses.cpp:21-70`; `wallet.cpp:2640-2654` |
| `getrawchangeaddress address_type?` | uses `-changetype`, else the default address type; reserves and keeps | `core:src/wallet/rpc/addresses.cpp:72-115`; `wallet.cpp:2656-2665` |
| `keypoolrefill newsize?` | needs unlock; -8 `Invalid parameter, expected valid size.`; tops up every active SPKM; -4 `Error refreshing keypool.` when the total stays below `newsize` | `core:src/wallet/rpc/addresses.cpp:218-258` |
| `getaddressinfo` | key fields: `desc` (PUBLIC, inferred, only when solvable), `parent_desc` (NORMALIZED), `iswatchonly` always false, `hdkeypath` with `h`, `hdseedid`, `hdmasterfingerprint` | `core:src/wallet/rpc/addresses.cpp:413-560` |

| Id | Requirement | Verified by |
|---|---|---|
| WK-401 | The keypool target, TopUp range arithmetic and `-keypool` clamp MUST match this section. | `test/functional/wallet_keypool.py`, `wallet_keypool_topup.py` |
| WK-402 | A used index MUST advance `next_index` past it and top up, also while locked when the cache allows. | `test/functional/wallet_keypool_topup.py`, probe:locked-topup |
| WK-403 | `getwalletinfo.keypoolsize` and `keypoolsize_hd_internal` MUST be the sums defined above (4000 each on a fresh default wallet with `-keypool` unset). | probe:keypool-counts |
| WK-404 | `getnewaddress`, `getrawchangeaddress` and `keypoolrefill` MUST match the table, including codes. | `test/functional/wallet_keypool.py`, `wallet_address_types.py`, `wallet_labels.py` |
| WK-405 | Change type selection MUST follow `TransactionChangeType`. | `test/functional/wallet_change_address.py`, `wallet_address_types.py` |
| WK-406 | Returning a reserved destination MUST decrement only when it is the most recent. | `test/functional/wallet_keypool.py`, differential |

---

## 5. Encryption at the RPC level

The cipher and KDF belong to `05-wallet-file-format`. This section covers the RPC contract.

| Code | Name | Texts (verbatim) | Source |
|---|---|---|---|
| -13 | `RPC_WALLET_UNLOCK_NEEDED` | `Error: Please enter the wallet passphrase with walletpassphrase first.` | `core:src/wallet/rpc/util.cpp:85-90` |
| -14 | `RPC_WALLET_PASSPHRASE_INCORRECT` | `Error: The wallet passphrase entered was incorrect.`; with a NUL in the passphrase, `walletpassphrase` uses the long `... is incorrect. It contains a null character (ie - a zero byte). ...` text and `walletpassphrasechange` uses `Error: The old wallet passphrase entered is incorrect. It contains a null character ...` | `core:src/wallet/rpc/encrypt.cpp:72-85`, `158-170` |
| -15 | `RPC_WALLET_WRONG_ENC_STATE` | `Error: running with an unencrypted wallet, but walletpassphrase was called.`; `... but walletpassphrasechange was called.`; `... but walletlock was called.`; `Error: running with an encrypted wallet, but encryptwallet was called.` | `core:src/wallet/rpc/encrypt.cpp:48-49`, `137-138`, `202-203`, `259-260` |
| -16 | `RPC_WALLET_ENCRYPTION_FAILED` | `Error: wallet does not contain private keys, nothing to encrypt.`; `Error: Failed to encrypt the wallet.` | `core:src/wallet/rpc/encrypt.cpp:255-256`, `277-278` |
| -17 | `RPC_WALLET_ALREADY_UNLOCKED` | defined, never thrown in 32.1 (no use outside `protocol.h`) | `core:src/rpc/protocol.h:105`; grep of `core:src` |
| -4 | `RPC_WALLET_ERROR` | `Error: the wallet is currently being used to rescan the blockchain for related transactions. Please call `abortrescan` before changing the passphrase.` (and `... before locking the wallet.`, `... before encrypting the wallet.`) | `core:src/wallet/rpc/encrypt.cpp:141-142`, `206-207`, `263-264` |
| -8 | `RPC_INVALID_PARAMETER` | `passphrase cannot be empty`; `Timeout cannot be negative.` | `core:src/wallet/rpc/encrypt.cpp:60-61`, `69-70`, `155-156`, `273-274` |

- **walletpassphrase passphrase timeout** (`core:src/wallet/rpc/encrypt.cpp:13-116`). `timeout` is required. A negative value gives -8,
  and values above 100000000 seconds are clamped. A per-wallet unlock mutex serialises calls. On success the wallet
  tops up the keypool, sets `nRelockTime = now + timeout`, and schedules a relock that is skipped if a later call has
  changed `nRelockTime`. Calling it on an unlocked wallet unlocks again and restarts the timer; it does not return
  -17. It has no rescan check.
- **walletpassphrasechange old new.** -15, -4 while rescanning, -8 for an empty argument, -14 for a wrong old
  passphrase. The wallet returns to its previous lock state (`wallet.cpp:647-677`). Returns null. Ours, when the new
  master key cannot be written (a full disk): -1 with the reason, and nothing has changed. Core does not look at the
  result.
- **walletlock.** -15, -4 while rescanning; sets `nRelockTime = 0` and locks (`core:src/wallet/rpc/encrypt.cpp:195-215`). Returns null.
- **encryptwallet passphrase** (`core:src/wallet/rpc/encrypt.cpp:221-283`; `wallet.cpp:850-923`). -16 for a private-keys-disabled wallet,
  -15 if already encrypted, -4 while rescanning, -8 for empty. It encrypts every SPKM in one DB transaction, unlocks,
  calls `SetupWalletGeneration` (a new seed and a new active descriptor set unless blank, `wallet.cpp:3726-3736`),
  locks, and rewrites the database. It returns the string `wallet encrypted; The keypool has been flushed and a new
  HD seed was generated. You need to make a new backup with the backupwallet RPC.`
- **Unlock check.** `CWallet::Unlock` tries each master key, then checks the decryption key against every SPKM; a
  partial match is fatal: `Error unlocking wallet: some keys decrypt but not all. Your wallet file may be corrupt.`
  (`wallet.cpp:626-645`, `3438-3451`; `core:src/wallet/scriptpubkeyman.cpp:978-1008`). `IsLocked` is false for unencrypted wallets
  (`wallet.cpp:3412-3419`). A locked encrypted SPKM returns no private keys (`core:src/wallet/scriptpubkeyman.cpp:1054-1067`).
- **getwalletinfo.unlocked_until** appears only for encrypted wallets and is `nRelockTime` (0 when locked)
  (`core:src/wallet/rpc/wallet.cpp:43-142`).

Which key-side RPCs call `EnsureWalletIsUnlocked`:

| Always | Conditionally | Never |
|---|---|---|
| `importdescriptors` (`core:src/wallet/rpc/backup.cpp:398`), `keypoolrefill` (`core:src/wallet/rpc/addresses.cpp:247`), `signmessage` (`core:src/wallet/rpc/signmessage.cpp:44`), `signrawtransactionwithwallet` (`core:src/wallet/rpc/spend.cpp:914`), `bumpfee` and `psbtbumpfee` (`spend.cpp:1109`), `createwalletdescriptor`, `addhdkey`, `derivehdkey` (`core:src/wallet/rpc/wallet.cpp:789`, `864`, `1005`) | `walletprocesspsbt` when `sign` (`spend.cpp:1648`); `gethdkeys` and `listdescriptors` when `private` | `getnewaddress`, `getrawchangeaddress`, `walletcreatefundedpsbt` |

| Id | Requirement | Verified by |
|---|---|---|
| WK-501 | The encryption RPCs MUST return the codes and texts of the table, in Core's check order. | `test/functional/wallet_encryption.py` |
| WK-502 | The wallet MUST NOT emit -17 for a repeated `walletpassphrase`; it MUST re-unlock and restart the timer. | `test/functional/wallet_encryption.py`, probe:relock-timer |
| WK-503 | `timeout` MUST be clamped to 100000000 seconds; a negative value MUST fail with -8. A superseded relock MUST NOT lock the wallet. | `test/functional/wallet_encryption.py`, probe:relock-timer |
| WK-504 | `encryptwallet` MUST rotate to a new seed and descriptor set for non-blank wallets, MUST end locked, and MUST return Core's string. | `test/functional/wallet_encryption.py`, `wallet_hd.py` |
| WK-505 | The RPCs in the "Always" column MUST fail with -13 when locked; the conditional ones MUST check only in the stated case. | `test/functional/wallet_encryption.py`, `wallet_listdescriptors.py`, `wallet_gethdkeys.py` |
| WK-506 | `walletpassphrasechange` MUST leave the lock state as it was. | `test/functional/wallet_encryption.py` |
| WK-507 | `walletpassphrasechange` MUST NOT succeed when the new master key is not in the file: the old passphrase stays the one that opens the wallet, in memory as well, and the call fails. | `rbw-wallet` `a_passphrase_that_cannot_be_written` |

---

## 6. Signing

### 6.1 ECDSA and low-R grinding

Core (`core:src/key.cpp:198-236`, default `grind = true` at `core:src/key.h:152`):

```cpp
    unsigned char extra_entropy[32] = {0};
    WriteLE32(extra_entropy, test_case);
    ...
    int ret = secp256k1_ecdsa_sign(secp256k1_context_sign, &sig, hash.begin(), UCharCast(begin()), secp256k1_nonce_function_rfc6979, (!grind && test_case) ? extra_entropy : nullptr);

    // Grind for low R
    while (ret && !SigHasLowR(&sig) && grind) {
        WriteLE32(extra_entropy, ++counter);
        ret = secp256k1_ecdsa_sign(secp256k1_context_sign, &sig, hash.begin(), UCharCast(begin()), secp256k1_nonce_function_rfc6979, extra_entropy);
    }
```

`SigHasLowR` is `compact_sig[0] < 0x80` on the 64-byte compact form (`core:src/key.cpp:198-208`). Core then verifies the
signature it made (`core:src/key.cpp:229-234`).

The `secp256k1` crate, identical in 0.29.1 and 0.30.0 (`crate:secp256k1-0.29.1/src/ecdsa/mod.rs:293-357`,
`crate:secp256k1-0.30.0/src/ecdsa/mod.rs:293-357`):

| | Core `CKey::Sign` | `sign_ecdsa_low_r` | `sign_ecdsa_grind_r(n)` |
|---|---|---|---|
| first attempt | RFC6979, null noncedata | RFC6979, null noncedata (`mod.rs:299`, `314`) | same |
| retry noncedata | 32 bytes, first 4 = counter LE, counter from 1 | 32 bytes, `[..4] = counter.to_le_bytes()`, counter from 1 (`mod.rs:322-324`) | same |
| accept test | compact `[0] < 0x80` | `compact[0] < 0x80` (`mod.rs:405-416`) | DER length `<= 71 - n` (`mod.rs:339-347`, `418-431`) |

`sign_ecdsa_low_r` and Core run the same sequence of nonces and stop on the same test, so they give the same
signature. (0.33.1, the version in use, has the same functions, `crate:secp256k1-0.33.1/src/ecdsa/mod.rs:247-295`
and `:400-416`. `rbw-keys` does not call the second two: it runs Core's loop itself and verifies the signature
afterwards, as Core does.) `sign_ecdsa_grind_r` stops on DER length, which also accepts a high R paired with a short S, so it can
stop earlier on a signature Core would reject and reroll.

### 6.2 Schnorr

- Core signs with an all-zero `aux_rand`: `// Use uint256{} as aux_rnd for now.` followed by
  `key.SignSchnorr(*hash, sig, merkle_root, {})` (`core:src/script/sign.cpp:111-113`). `KeyPair::SignSchnorr` passes
  `aux.data()` to `secp256k1_schnorrsig_sign32` and verifies afterwards (`core:src/key.cpp:440-454`). Schnorr signatures from
  Core are therefore deterministic.
- In the crate, `sign_schnorr_with_aux_rand(msg, keypair, &[0u8; 32])` makes the same call. `sign_schnorr` (with
  `rand-std`) uses random aux, and `sign_schnorr_no_aux_rand` passes a null pointer
  (`crate:secp256k1-0.29.1/src/schnorr.rs:128-145`). The vendored libsecp256k1 masks a null aux with a precomputed
  tagged hash of 32 zero bytes (`crate:secp256k1-sys-0.10.1/depend/secp256k1/src/modules/schnorrsig/main_impl.h:61-77`;
  Core's copy `core:src/secp256k1/src/modules/schnorrsig/main_impl.h:49-65`), which should give the same nonce.
- The key-path tweak: with a merkle root, `KeyPair` tweaks by `TapTweak(internal, root)`; with an all-zero root it
  tweaks with no script; with no root pointer (script path) it does not tweak (`core:src/key.cpp:423-436`).
- The sighash byte is appended only when the type is not DEFAULT (`core:src/script/sign.cpp:114`). Taproot signing needs every spent
  output, no annex and no OP_CODESEPARATOR, and script-path signing needs the leaf hash (`core:src/script/sign.cpp:79-101`).

### 6.3 Sighash types

- Accepted strings: `DEFAULT`, `ALL`, `ALL|ANYONECANPAY`, `NONE`, `NONE|ANYONECANPAY`, `SINGLE`,
  `SINGLE|ANYONECANPAY`. Anything else gives -8 `'%s' is not a valid sighash parameter.` (`core:src/core_io.cpp:264-281`;
  `core:src/rpc/util.cpp:362-372`).
- ECDSA treats DEFAULT as ALL (`core:src/script/sign.cpp:69-70`). ECDSA does not sign with an uncompressed key in witness v0, or in
  witness v0 without a valid amount (`core:src/script/sign.cpp:62-67`).
- Raw-transaction signing skips an input with SIGHASH_SINGLE when there is no output at its index
  (`core:src/script/sign.cpp:1027`, `1061-1064`).
- PSBT sighash rules are in 7.6.

### 6.4 signrawtransactionwithwallet and signrawtransactionwithkey

| | `signrawtransactionwithwallet hexstring prevtxs? sighashtype?` | `signrawtransactionwithkey hexstring privkeys prevtxs? sighashtype?` |
|---|---|---|
| unlock | required (`spend.cpp:914`) | n/a |
| decode error | -22 `TX decode failed. Make sure the tx has at least one input.` (`spend.cpp:908-910`) | same (`core:src/rpc/rawtransaction.cpp:785-787`) |
| keys | every SPKM in turn until complete (`wallet.cpp:2213-2226`) | each WIF; -5 `Invalid private key` (`core:src/rpc/rawtransaction.cpp:789-802`) |
| coins | the chain's view, then `prevtxs` (`spend.cpp:917-924`) | the node's view, then `prevtxs` (`core:src/rpc/rawtransaction.cpp:805-813`) |
| `prevtxs` redeem/witness scripts | ignored: parsed with a null keystore (`spend.cpp:924`; `core:src/rpc/rawtransaction_util.cpp:255`) | added to the keystore after checks (`core:src/rpc/rawtransaction_util.cpp:255-317`) |
| default sighash | DEFAULT (`spend.cpp:926-929`) | DEFAULT (`core:src/rpc/rawtransaction_util.cpp:325-330`) |

`prevtxs` parsing (`core:src/rpc/rawtransaction_util.cpp:204-324`): -22 `expected object with {"txid'","vout","scriptPubKey"}`,
-22 `vout cannot be negative`, -22 `Previous output scriptPubKey mismatch:\n<asm>\nvs:\n<asm>`, -8 `Missing
redeemScript/witnessScript`, -8 `redeemScript does not correspond to witnessScript`, -8 `redeemScript/witnessScript
does not match scriptPubKey`. A missing `amount` becomes `MAX_MONEY` and the height becomes 1 (`243-248`).

Result (`core:src/rpc/rawtransaction_util.cpp:339-359`, `188-202`): `{hex, complete, errors?}`; `errors` is present only when
non-empty, and each entry is `{txid, vout, witness:[hex], scriptSig, sequence, error}`. A per-input `Missing amount`
is not listed: it becomes -3 `Missing amount for <txout>`. Per-input texts (`core:src/script/sign.cpp:1050-1088`): `Input not found
or already spent`, `Unable to sign input, invalid stack size (possibly missing key)`, `CHECK(MULTI)SIG failing with
non-zero signature (possibly need more signatures)`, or the script error string.

### 6.5 Message signing

- Hash: double SHA-256 of `compactsize(24) || "Bitcoin Signed Message:\n" || compactsize(len) || message`
  (`core:src/common/signmessage.cpp:27`, `76-82`; string serialization `core:src/serialize.h:831-836`;
  `HashWriter::GetHash` `core:src/hash.h:123-128`). rust-bitcoin's `signed_msg_hash` builds the same bytes
  (`crate:bitcoin-0.32.102/src/sign_message.rs:19`, `204-211`).
- Signature: a 65-byte recoverable signature, RFC6979 with null noncedata and no grinding; the header is
  `27 + recid + (compressed ? 4 : 0)`; base64 (`core:src/key.cpp:251-272`; `signmessage.cpp:60-74`). The crate's
  `sign_ecdsa_recoverable` uses null noncedata too (`crate:secp256k1-0.29.1/src/ecdsa/recovery.rs:163-169`).
- Verification (`signmessage.cpp:29-58`; `core:src/pubkey.cpp:300-318`): an invalid address gives
  `ERR_INVALID_ADDRESS`; a non-P2PKH address gives `ERR_ADDRESS_NO_KEY`; bad base64 gives `ERR_MALFORMED_SIGNATURE`.
  A wrong length or failed recovery gives `ERR_PUBKEY_NOT_RECOVERED`, and a pubkey-hash mismatch gives
  `ERR_NOT_SIGNED`. Recovery uses `recid = (h - 27) & 3` and `compressed = ((h - 27) & 4) != 0` on the signed integer,
  for any header byte `h`.

| RPC | Result and errors | Source |
|---|---|---|
| `signmessage address message` | base64 string; needs unlock; -5 `Invalid address`; -3 `Address does not refer to key`; -5 `Sign failed`; -4 `Private key not available` | `core:src/wallet/rpc/signmessage.cpp:14-70`; `signmessage.cpp:84-93`; `core:src/wallet/scriptpubkeyman.cpp:1360-1376`; `wallet.cpp:2283-2294` |
| `verifymessage address signature message` | `true`/`false`; -5 `Invalid address`; -3 `Address does not refer to key`; -3 `Malformed base64 encoding`; false for not-recovered and not-signed | `core:src/rpc/signmessage.cpp:21-63` |
| `signmessagewithprivkey privkey message` | base64 string; -5 `Invalid private key`; -5 `Sign failed` | `core:src/rpc/signmessage.cpp:66-105` |

### 6.6 MuSig2

- The PSBT carries participant keys (input 0x1a, output 0x08), public nonces (0x1b) and partial signatures (0x1c)
  (`core:src/psbt.h:33-90`).
- Round 1 makes a nonce and stores the secret nonce under `MuSig2SessionID(script_pubkey, part_pubkey, sighash,
  pubnonce)` (`core:src/script/sign.cpp:118-144`). Round 2 needs a nonce from every participant, finds the stored secret nonce,
  produces the partial signature and deletes the session (`core:src/script/sign.cpp:146-190`). Aggregation needs every nonce and
  partial signature and appends the sighash byte when it is not DEFAULT (`core:src/script/sign.cpp:192-220`).
- Secret nonces live in memory only, so a session does not survive a restart: "this map is held only in memory and
  must not be written to disk" (`core:src/wallet/scriptpubkeyman.h:291-302`).

### 6.7 Size estimation and dummy signatures

- Estimation is descriptor based. `MaxInputWeight` = `(32 + 4 + 4 + scriptsig_len) * 4 + witstack_len +
  MaxSatisfactionWeight(use_max_sig)` (`core:src/wallet/spend.cpp:69-90`). `use_max_sig` is `!CanGrindR() ||
  input is external` (`spend.cpp:55-59`, `72`). `CanGrindR` is `!DISABLE_PRIVATE_KEYS` (`wallet.cpp:4178-4181`), so
  watch-only and external-signer wallets assume 72-byte signatures.
- ECDSA signature size including the sighash byte: 71 when grinding, 72 otherwise. Schnorr: 65
  (`core:src/script/descriptor.cpp:1239-1241`). Satisfaction formulas: `pkh` `1+sig+1+keysize` (`core:src/script/descriptor.cpp:1257-1287`),
  `wpkh` `1+sig+1+33` (`1290-1320`), `multi` `1+(1+sig)*k` (`1350-1393`), `multi_a` `66k + (n-k)`
  (`1396-1439`), `sh`/`wsh` wrappers (`1442-1530`). Miniscript always assumes high R (`core:src/script/descriptor.cpp:1768-1772`).
  `tr()` assumes a key-path spend, `1 + 65` (a FIXME in Core, `core:src/script/descriptor.cpp:1599-1602`).
- A caller-provided input weight overrides the estimate (`spend.cpp:126-141`). `walletcreatefundedpsbt` documents 73
  bytes as the maximum DER size for that field (`spend.cpp:1690-1694`).
- Dummy signers (`core:src/script/sign.cpp:956-1004`): `DUMMY_SIGNATURE_CREATOR` (r 32, s 32) gives a 71-byte DER-plus-hashtype
  signature, `DUMMY_MAXIMUM_SIGNATURE_CREATOR` (r 33) gives 72. Schnorr dummies are 64 zero bytes; MuSig2 dummies
  are a zero nonce and a partial signature of one. `SignPSBTInput` uses the dummy only when it has no transaction
  data (`core:src/psbt.cpp:726-731`).

### 6.8 Requirements

| Id | Requirement | Verified by |
|---|---|---|
| WK-601 | ECDSA signing MUST use `secp256k1::Secp256k1::sign_ecdsa_low_r` (or an equivalent with Core's exact nonce sequence and `compact[0] < 0x80` test) for every wallet signature, and MUST NOT use `sign_ecdsa_grind_r`. | `src/test/key_tests.cpp` (low-R loop), differential (byte-equal signatures over the same PSBT) |
| WK-602 | Every ECDSA and Schnorr signature MUST be verified after signing, as Core does. | `src/test/key_tests.cpp` |
| WK-603 | Schnorr signing MUST pass 32 zero bytes as `aux_rand`, so output is byte-equal to Core. | differential, `src/test/data/bip341_wallet_vectors.json` |
| WK-604 | Sighash parsing, the ECDSA DEFAULT→ALL alias, the appended byte rule and the SIGHASH_SINGLE skip MUST match 6.2 and 6.3. | `test/functional/rpc_signrawtransactionwithkey.py`, `wallet_signrawtransactionwithwallet.py`, `rpc_psbt.py` |
| WK-605 | Both raw signing RPCs MUST match 6.4, including the ignored scripts in the wallet variant and the -3 `Missing amount` exception. | `test/functional/rpc_signrawtransactionwithkey.py`, `wallet_signrawtransactionwithwallet.py` |
| WK-606 | Message verification MUST use Core's header arithmetic, not `MessageSignature::from_slice`. | `test/functional/wallet_signmessagewithaddress.py`, `rpc_signmessagewithprivkey.py`, probe:verifymessage-header |
| WK-607 | MuSig2 secret nonces MUST be held in memory only, MUST be used at most once, and MUST be deleted after the partial signature. | `test/functional/wallet_musig.py` |
| WK-608 | Size estimation MUST use the descriptor formulas of 6.7 with Core's `use_max_sig` rule. | `test/functional/wallet_fundrawtransaction.py`, `wallet_send.py`, differential |

---

## 7. PSBT

### 7.1 Versions

- Core reads versions 0 and 2. A version above `PSBT_HIGHEST_VERSION` (2) fails `Unsupported version number`, and 1
  fails `There is no PSBT version 1` (`psbt.h:97`, `1350-1614`). The constructor asserts 0 or 2 and defaults to 2
  (`psbt.cpp:21-35`; `psbt.h:1269`).
- The `VERSION` global field is written only when the version is above 0 (`psbt.h:1272-1346`), so a v0 PSBT read with
  an explicit `VERSION 0` field is written back without it.
- `decodepsbt` always returns `psbt_version` (0 when absent), `tx` only below version 2, and the v2 globals only at
  version 2 (`core:src/rpc/rawtransaction.cpp:1138-1178`).

| RPC | Default | `psbt_version` argument | Bad value | Source |
|---|---|---|---|---|
| `createpsbt` | 2 | position 5 | -8 `The PSBT version can only be 2 or 0` | `core:src/rpc/rawtransaction.cpp:1738`, `1756-1763` |
| `converttopsbt` | 2 | position 3 | same | `core:src/rpc/rawtransaction.cpp:1791`, `1825-1832` |
| `walletcreatefundedpsbt` | 2 | position 6 | same | `spend.cpp:1738`, `1788-1796` |
| `psbtbumpfee` | 2 | `options.psbt_version` | same | `spend.cpp:1013`, `1053`, `1095-1100`, `1154` |
| `send`, `sendall` (PSBT output) | 2 | none | | `spend.cpp:112` (`FinishTransaction`) |
| `joinpsbts` | v0 only | none | -8 `joinpsbts only operates on version 0 PSBTs` | `core:src/rpc/rawtransaction.cpp:1928` |

The 32.1 release notes record the v2 default and the argument (`core:doc/release-notes.md:139-142`).

### 7.2 Fields

Key types (`psbt.h:33-90`). "v0" and "v2" say where a field is allowed; a v2-only field in a v0 PSBT fails
`... is not allowed in PSBTv0` (`psbt.h:583-931`, `1122-1231`, `1350-1614`).

| Map | Type | Field | v0 | v2 |
|---|---|---|---|---|
| global | 0x00 | UNSIGNED_TX | required | forbidden (`PSBT_GLOBAL_UNSIGNED_TX is not allowed in PSBTv2`) |
| global | 0x01 | XPUB | yes | yes |
| global | 0x02 | TX_VERSION | no | required |
| global | 0x03 | FALLBACK_LOCKTIME | no | optional |
| global | 0x04 | INPUT_COUNT | no | required |
| global | 0x05 | OUTPUT_COUNT | no | required |
| global | 0x06 | TX_MODIFIABLE | no | optional |
| global | 0xFB | VERSION | optional | required |
| global | 0xFC | PROPRIETARY | yes | yes |
| input | 0x00-0x08 | NON_WITNESS_UTXO, WITNESS_UTXO, PARTIAL_SIG, SIGHASH, REDEEMSCRIPT, WITNESSSCRIPT, BIP32_DERIVATION, SCRIPTSIG, SCRIPTWITNESS | yes | yes |
| input | 0x0A-0x0D | RIPEMD160, SHA256, HASH160, HASH256 preimages | yes | yes |
| input | 0x0E, 0x0F | PREVIOUS_TXID, OUTPUT_INDEX | no | required |
| input | 0x10 | SEQUENCE | no | optional |
| input | 0x11, 0x12 | REQUIRED_TIME_LOCKTIME, REQUIRED_HEIGHT_LOCKTIME | no | optional |
| input | 0x13-0x18 | TAP_KEY_SIG, TAP_SCRIPT_SIG, TAP_LEAF_SCRIPT, TAP_BIP32_DERIVATION, TAP_INTERNAL_KEY, TAP_MERKLE_ROOT | yes | yes |
| input | 0x1A-0x1C | MUSIG2_PARTICIPANT_PUBKEYS, MUSIG2_PUB_NONCE, MUSIG2_PARTIAL_SIG | yes | yes |
| input | 0xFC | PROPRIETARY | yes | yes |
| output | 0x00-0x02 | REDEEMSCRIPT, WITNESSSCRIPT, BIP32_DERIVATION | yes | yes |
| output | 0x03, 0x04 | AMOUNT, SCRIPT | no | required |
| output | 0x05-0x07 | TAP_INTERNAL_KEY, TAP_TREE, TAP_BIP32_DERIVATION | yes | yes |
| output | 0x08 | MUSIG2_PARTICIPANT_PUBKEYS | yes | yes |
| output | 0xFC | PROPRIETARY | yes | yes |

Magic `psbt\xff` (`psbt.h:33`), separator 0x00 (`psbt.h:90`), maximum file size 100 MB (`psbt.h:94`).

### 7.3 Serialization order and parse errors

- **Global** (`psbt.h:1272-1346`): v0 writes UNSIGNED_TX without witnesses. Then XPUBs. Then v2 writes TX_VERSION,
  FALLBACK_LOCKTIME if set, INPUT_COUNT, OUTPUT_COUNT and TX_MODIFIABLE if set. Then VERSION if above 0, then
  proprietary, unknown, the separator, the inputs and the outputs.
- **Input** (`psbt.h:360-555`): the UTXOs. Then, only when not finalized: partial sigs, sighash, redeem script,
  witness script, BIP32 paths, the four preimage maps, tap key sig, tap script sigs, tap leaf scripts, tap BIP32 paths,
  tap internal key, tap merkle root, MuSig2 participants, public nonces, partial sigs. Then final scriptSig, final
  witness, the v2 fields (previous txid, output index, then sequence and the two locktimes when set), proprietary,
  unknown, separator.
- **Output** (`psbt.h:984-1063`): redeem, witness, BIP32 paths, v2 amount and script, then **proprietary before the
  taproot fields** (`psbt.h:1009-1013`), tap internal key, tap tree, tap BIP32 paths, MuSig2 participants, unknown,
  separator.
- **Entry order within a field** follows Core's containers: `partial_sigs` is keyed by key id (hash160), not by
  pubkey; `hd_keypaths` by `CPubKey`; `m_tap_script_sigs` by (x-only key, leaf hash); `m_xpubs` by `KeyOriginInfo`;
  `unknown` by key bytes; proprietary by `PSBTProprietary::operator<` (`psbt.h:293-322`, `946-954`, `1246-1251`,
  `107`; `core:src/script/keyorigin.h:19`).
- **Parse errors** (`psbt.h:583-931`, `1122-1231`, `1350-1614`), verbatim: `Invalid PSBT magic bytes` (1355);
  `Duplicate Key, global key ...`, `... input key ...`, `... output key ...`; `Unsigned tx does not have empty
  scriptSigs and scriptWitnesses.` (1405); `Unsupported version number` (1485); `Separator is missing at the end of
  the global map` (1511), `... of an input map` (922), `... of an output map` (1222); `No unsigned transaction was
  provided` (1520); `PSBT_GLOBAL_TX_VERSION is not allowed in PSBTv0` and the same for `FALLBACK_LOCKTIME`,
  `INPUT_COUNT`, `OUTPUT_COUNT`, `TX_MODIFIABLE` (1524-1536); `There is no PSBT version 1` (1541);
  `PSBT_GLOBAL_TX_VERSION is required in PSBTv2`, `PSBT_GLOBAL_INPUT_COUNT is required in PSBTv2`,
  `PSBT_GLOBAL_OUTPUT_COUNT is required in PSBTv2` (1546-1552); `PSBT_GLOBAL_UNSIGNED_TX is not allowed in PSBTv2`
  (1556); `Unknown PSBT version` (1560); `Previous txid is not allowed in PSBTv0`, `Previous output's index is not
  allowed in PSBTv0`, `Sequence is not allowed in PSBTv0`, `Required time based locktime is not allowed in PSBTv0`,
  `Required height based locktime is not allowed in PSBTv0` (729-772); `Required time based locktime is invalid
  (less than 500000000)`, `Required height based locktime is invalid (greater than or equal to 500000000)`,
  `Required height based locktime is invalid (0)` (764-779); the taproot signature, leaf and path length texts
  (788-843); `Input musig2 pubnonce key is not expected size of 67 or 99 bytes`, `Input musig2 pubnonce value is not
  66 bytes`, `Input musig2 partial sig key is not expected size of 67 or 99 bytes` (870-888); `Previous TXID is
  required in PSBTv2` (928); `Previous output's index is required in PSBTv2` (931); `Output amount is not allowed in
  PSBTv0`, `Output script is not allowed in PSBTv0` (1123, 1133); the output taproot tree texts (1152-1187);
  `Output amount is required in PSBTv2`, `Output script is required in PSBTv2` (1228, 1231); `Non-witness UTXO does
  not match outpoint hash`, `Input specifies output index that does not exist` (1578-1588); `Inputs provided does
  not match the number of inputs in transaction.` (1596); `Outputs provided does not match the number of outputs in
  transaction.` (1612).
  `DecodeBase64PSBT` adds `invalid base64`, and `DecodeRawPSBT` adds `extra data after PSBT`
  (`psbt.cpp:862-883`). RPCs wrap these as -22 `TX decode failed %s` (`core:src/rpc/rawtransaction.cpp:1132`; `spend.cpp:1635`).

### 7.4 Unknown and proprietary

Unknown keys go to `unknown` in each map and are written back after proprietary entries. Proprietary keys keep
identifier, subtype, key and value (`psbt.h:107`, `321-322`, `953-954`, `1250-1251`). `decodepsbt` prints proprietary
as `[{identifier, subtype, key, value}]` and unknown as an object of hex pairs (`core:src/rpc/rawtransaction.cpp:1180-1200`).

### 7.5 Merge, inputs, outputs and locktime

- `Merge` requires the same `GetUniqueID` and the same version. It ANDs the modifiable flags except bit 2
  (has SIGHASH_SINGLE), which it ORs (`psbt.cpp:37-74`). `GetUniqueID` zeroes sequences for v2
  (`psbt.cpp:146-159`). `combinepsbt` fails with -8 `Parameter 'txs' cannot be empty` or -8 `PSBTs not compatible
  (different transactions)` (`core:src/rpc/rawtransaction.cpp:1648`, `1660`).
- v2 `AddInput` needs modifiable bit 0 and `AddOutput` needs bit 1 (`psbt.cpp:161-265`).
- `ComputeTimeLock` uses the per-input time or height requirements in v2, else the fallback locktime or 0
  (`psbt.cpp:86-118`). `GetUnsignedTx` defaults a missing sequence to final (`psbt.cpp:120-144`).

### 7.6 Signing a PSBT input

`SignPSBTInput` (`psbt.cpp:643-758`):

1. Return success if the input is already finalized and verifies (`652-654`).
2. Take the UTXO from `non_witness_utxo` (checked against the outpoint, else `MISSING_INPUTS`) or `witness_utxo`
   (then a witness signature is required) (`664-683`).
3. The sighash is the option if given, else DEFAULT for taproot and ALL otherwise (`690`). If the PSBT has a different
   sighash field, the result is `SIGHASH_MISMATCH` (`693-695`). The field is written when it is not DEFAULT for
   taproot, or not DEFAULT/ALL otherwise (`699-702`). Existing signatures must carry that sighash
   (`705-722`).
4. Sign with the real creator when transaction data exists (`726-731`), require a witness signature if needed
   (`733`), and keep the result unfinalized when `finalize` is false (`736`). A witness signature sets
   `witness_utxo` (`741-746`).

`RemoveUnnecessaryTransactions` drops `non_witness_utxo` only if every input is segwit v1 or later and none uses
ANYONECANPAY (`psbt.cpp:760-795`). `FinalizePSBT` re-signs with a dummy provider and the PSBT's own sighash
(`psbt.cpp:797-816`).

`CWallet::FillPSBT` (`wallet.cpp:2228-2281`) adds `non_witness_utxo` from wallet transactions, runs every SPKM's
`FillPSBT`, removes unneeded transactions, and sets `complete` if every input is signed and verifies. The descriptor
SPKM (`core:src/wallet/scriptpubkeyman.cpp:1378-1471`) finds a provider by script, BIP32 paths, the taproot output key or tap paths.
It signs through a hiding provider that hides secrets when `sign` is false and origins when `bip32_derivs` is false,
and fills outputs with `UpdatePSBTOutput` (`psbt.cpp:597-620`). Fill options are `{sign=true, sighash_type=none,
finalize=true, bip32_derivs=true}` (`core:src/common/types.h:31-51`).

`PSBTError` → RPC (`core:src/common/types.h:19-27`; `core:src/common/messages.cpp:97-116`; `core:src/rpc/util.cpp:384-393`):

| Error | Text | Code |
|---|---|---|
| MISSING_INPUTS | `Inputs missing or spent` | -25 |
| SIGHASH_MISMATCH | `Specified sighash value does not match value stored in PSBT` | -22 |
| EXTERNAL_SIGNER_NOT_FOUND | `External signer not found` | -25 |
| EXTERNAL_SIGNER_FAILED | `External signer failed to sign` | -25 |
| UNSUPPORTED | `Signer does not support PSBT` | -8 |
| INCOMPLETE | `Input needs additional signatures or other data` | -25 |
| INVALID_TX | `The transaction cannot be valid` | -25 |

### 7.7 PSBT RPCs and roles

Roles are creator, updater, signer, finalizer, extractor (`psbt.h:1622-1628`; names `psbt.cpp:851-860`).

| RPC | Roles | Notes | Source |
|---|---|---|---|
| `walletcreatefundedpsbt` | creator, updater | fills without signing; `bip32derivs` default true; result `{psbt, fee, changepos}` | `spend.cpp:1674-1817` |
| `walletprocesspsbt psbt sign=true sighashtype? bip32derivs=true finalize=true` | updater, signer, finalizer | unlock when `sign`; `{psbt, complete, hex?}`, `hex` when complete | `spend.cpp:1590-1672` |
| `psbtbumpfee` | creator, updater | needs unlock; fills with `sign=false` | `spend.cpp:1104-1162` |
| `send`, `sendall` | all | `FinishTransaction` fills once unsigned with paths, then signs without paths, so an external signer is asked once | `spend.cpp:96-149`; callers `1298`, `1585` |
| `createpsbt`, `converttopsbt` | creator | `converttopsbt`: `permitsigdata` false, -22 `Inputs must not have scriptSigs and scriptWitnesses` | `core:src/rpc/rawtransaction.cpp:1728-1843` |
| `decodepsbt`, `analyzepsbt` | inspection | | `core:src/rpc/rawtransaction.cpp:1074-1200`, `1975-2083` |
| `combinepsbt` | combiner | | `core:src/rpc/rawtransaction.cpp:1623-1670` |
| `finalizepsbt psbt extract=true` | finalizer, extractor | `{psbt?, hex?, complete}` | `core:src/rpc/rawtransaction.cpp:1672-1722` |
| `joinpsbts` | creator | v0 only; -8 `At least two PSBTs are required to join PSBTs.`; -8 `Input %s:%d exists in multiple PSBTs` | `core:src/rpc/rawtransaction.cpp:1892-1973` |
| `utxoupdatepsbt psbt descriptors?` | updater | node: txindex, mempool, UTXO set; descriptor `range` default 1000 | `core:src/rpc/rawtransaction.cpp:160-238`, `1845-1890` |
| `descriptorprocesspsbt psbt descriptors sighashtype? bip32derivs=true finalize=true` | updater, signer, finalizer | takes descriptors, possibly with private keys | `core:src/rpc/rawtransaction.cpp:2085-2170` |

### 7.8 What rust-bitcoin's `Psbt` cannot represent

- Any version other than 0 (`crate:bitcoin-0.32.102/src/psbt/map/global.rs:163-168`).
- The v2 global fields 0x02-0x06, the v2 input fields 0x0E-0x12, and the v2 output fields 0x03/0x04: there are no
  constants for them (`crate:bitcoin-0.32.102/src/psbt/map/global.rs:14-20`, `crate:bitcoin-0.32.102/src/psbt/map/input.rs:26-64`, `crate:bitcoin-0.32.102/src/psbt/map/output.rs:13-25`).
- The MuSig2 fields 0x1A-0x1C (input) and 0x08 (output): same lists.
- Core's entry order (7.3) is not a guarantee of the crate's serializer.
- Its reader leaves what follows the PSBT unread, and does not check that a non-witness UTXO is the transaction the
  input spends or has the output (`crate:bitcoin-0.32.103/src/psbt/serialize.rs:79-129`); Core refuses both
  (`core:src/psbt.cpp:871-883`, `core:src/psbt.h:1573-1591`). It refuses a preimage that does not hash to its key
  (`crate:bitcoin-0.32.103/src/psbt/map/input.rs:500-527`), which Core keeps unchecked (`core:src/psbt.h:665-724`).
- Its fields are typed where Core keeps bytes: a BIP32 key is written compressed and a hybrid key uncompressed, an
  x-only key has to be a point, a 65-byte taproot signature of type 0 is written in 64 bytes and one of an undefined
  type is refused, a proprietary subtype is one byte (`crate:bitcoin-0.32.103/src/psbt/raw.rs:166`), a global xpub
  has to be an xpub or a tpub, and a non-witness UTXO is written with its witnesses. It writes the partial data of a
  finalized input, which Core leaves out (`core:src/psbt.h:359-555`).
- It writes an output's taproot tree in its builder's order, the leaf added last first at each node
  (`crate:bitcoin-0.32.103/src/psbt/serialize.rs:354-376`); Core writes the leaves in the order it read them
  (`core:src/psbt.h:1145-1175`).

Within these limits `conformance/differential/rust-bitcoin/` compares our PSBT v0 with the crate's, record by record.

### 7.9 Our module's scope

One PSBT module in the wallet with v0 and v2 maps, every field of 7.2, unknown and proprietary round-trip, Core's
write order and container order, Core's parse errors, merge, v2 add-input/add-output, `ComputeTimeLock`,
`SignPSBTInput`, `FinalizePSBT`, `RemoveUnnecessaryTransactions`, analysis, and base64 handling. It converts to
`bitcoin::Transaction` for sighash computation and extraction only.

### 7.10 Requirements

| Id | Requirement | Verified by |
|---|---|---|
| WK-701 | The module MUST read v0 and v2, MUST refuse 1 and anything above 2 with Core's text, and MUST write VERSION only above 0. | `test/functional/rpc_psbt.py`, `test/functional/data/rpc_psbt.json`, probe:psbt-v0-version-field |
| WK-702 | Each creating RPC MUST default to version 2 and accept `psbt_version` 0 or 2 as in 7.1. | `test/functional/rpc_psbt.py` |
| WK-703 | Serialization MUST be byte-equal to Core, including the output map's proprietary-before-taproot order and container order. | `test/functional/data/rpc_psbt.json`, differential |
| WK-704 | Unknown and proprietary entries MUST round-trip unchanged. | `test/functional/data/rpc_psbt.json`, `src/test/psbt_tests.cpp` |
| WK-705 | Parse errors MUST carry Core's texts behind `TX decode failed `. | `test/functional/data/rpc_psbt.json` (`invalid`) |
| WK-706 | Merge and the v2 modifiable rules MUST follow 7.5. | `test/functional/rpc_psbt.py` |
| WK-707 | `SignPSBTInput` MUST follow the steps of 7.6, including the sighash rules and the witness-UTXO requirement. | `test/functional/rpc_psbt.py`, `src/wallet/test/psbt_wallet_tests.cpp` |
| WK-708 | `PSBTError` MUST map to the texts and codes of 7.6. | `test/functional/rpc_psbt.py`, `wallet_signer.py` |
| WK-709 | Calls that carry descriptors or private keys (`descriptorprocesspsbt`, `getdescriptorinfo`, `deriveaddresses`, `signrawtransactionwithkey`, `signmessagewithprivkey`) MUST be served by the wallet side and never forwarded to the node, per the plan. | probe:no-forward (node `--api-log` shows none) |
| WK-710 | The other PSBT RPCs in 7.7 SHOULD also be served locally, because PSBTs carry key origins and global xpubs. Node data they need (UTXOs, transactions) is fetched with key-free node calls. | probe:no-forward |

---

## 8. External signer protocol

### 8.1 Commands

The signer is a command line from `-signer=<cmd>` (`core:src/wallet/init.cpp:67`). Core splits it and appends
arguments (`core:src/external_signer.cpp:19-127`). The API is documented in `core:doc/external-signer.md:79-226`.

| Call | Arguments | stdin | Expected stdout | Source |
|---|---|---|---|---|
| enumerate | `<cmd> enumerate` | none | JSON array of `{fingerprint, model?, error?}` | `external_signer.cpp:27-68` |
| getdescriptors | `<cmd> --fingerprint <fpr> --chain <chain> getdescriptors --account <n>` | none | `{"receive":[desc...], "internal":[desc...]}` | `external_signer.cpp:75-78`; `wallet.cpp:3686-3719` |
| displayaddress | `<cmd> --fingerprint <fpr> --chain <chain> displayaddress --desc <desc>` | none | `{"address":"<addr>"}` or `{"error":...}` | `external_signer.cpp:70-73`; `core:src/wallet/external_signer_scriptpubkeyman.cpp:65-85` |
| signtx | `<cmd> --stdin --fingerprint <fpr> --chain <chain>` | `signtx <base64 psbt>`, here always of version 0 (WK-809) | `{"psbt":"<base64>"}` or `{"error":...}` | `external_signer.cpp:80-127` |

- `<chain>` is `main`, `test`, `testnet4`, `signet` or `regtest` (`core:src/util/chaintype.cpp:12-24`;
  `core:src/kernel/chainparams.h:109`).
- **Process handling** (`core:src/common/run_command.cpp:16-44`). stdin is written only if non-empty. Only the
  **first line** of stdout is parsed as JSON, and only the first line of stderr is kept. A non-zero exit gives
  `RunCommandParseJSON error: process(%s) returned %d: %s`; bad JSON gives `Unable to parse JSON: <line>`. There is
  no timeout.
- **enumerate** (`external_signer.cpp:27-68`): `'%s' received invalid response, expected array of signers`;
  an `error` field gives `'%s' error: %s` (or `'%s' error` if it is not a string); `'%s' received invalid response,
  missing signer fingerprint`; `'%s' received invalid fingerprint, must be 8 hex characters`. Duplicate fingerprints
  are skipped, and `model` becomes the name.
- **Signer choice** (`core:src/wallet/external_signer_scriptpubkeyman.cpp:54-63`): no `-signer` gives `restart bitcoind with
  -signer=<cmd>`; none found gives `No external signers found`; more than one gives `More than one external signer
  found. Please connect only one at a time.`
- **Wallet creation** (`wallet.cpp:3676-3724`). For account 0, a non-object reply or a non-array `receive`/`internal`
  gives `SetupDescriptorScriptPubKeyMans: Unexpected result`. A bad descriptor gives `...: Invalid descriptor "<desc>"
  (<error>)`. A descriptor without an output type is skipped. Each one becomes an active `ExternalSignerScriptPubKeyMan`
  for its type and side. Only the first element of a multipath descriptor is used (`descs.at(0)`, `3709`).
- **Signing** (`core:src/wallet/external_signer_scriptpubkeyman.cpp:88-114`). When not signing, it fills like a descriptor SPKM. When
  signing, it returns at once if all inputs are signed. Otherwise it needs exactly one signer
  (`EXTERNAL_SIGNER_NOT_FOUND`). The fingerprint must appear in some input's BIP32 or tap BIP32 paths, else
  `Signer fingerprint <fpr> does not match any of the inputs:\n<base64>` (`external_signer.cpp:85-101`). A signer
  error, a missing `psbt` (`Unexpected result from signer`) or a bad PSBT (`TX decode failed %s`) gives
  `EXTERNAL_SIGNER_FAILED`. On success the returned PSBT **replaces** the wallet's copy, and is finalized when
  `finalize` is set (`external_signer.cpp:118-124`).
- **RPCs.** `enumeratesigners` → `{signers:[{fingerprint, name}]}`; -1 `Error: restart bitcoind with -signer=<cmd>`;
  other failures -1 with the exception text (`core:src/rpc/external_signer.cpp:24-82`). `walletdisplayaddress
  address` → `{address}`; -5 `Invalid address`; signer errors -1 `Signer returned error: %s`, `Signer did not echo
  address`, `Signer echoed unexpected address %s` (`core:src/wallet/rpc/addresses.cpp:680-718`; `core:src/wallet/external_signer_scriptpubkeyman.cpp:65-85`).

### 8.2 Requirements

| Id | Requirement | Verified by |
|---|---|---|
| WK-801 | The wallet MUST invoke the signer with Core's argument vectors and stdin text for each call in 8.1, but for the version of the PSBT (WK-809). | `test/functional/wallet_signer.py`, `rpc_signer.py` (with their mock signer) |
| WK-802 | It MUST parse only the first stdout line, treat a non-zero exit as failure with Core's text, and accept `"error": null` as no error. | `test/functional/rpc_signer.py`, probe:signer-io |
| WK-803 | It MUST apply Core's enumerate, signer-choice, fingerprint-match and result checks with Core's texts. | `test/functional/wallet_signer.py` |
| WK-804 | External-signer wallet creation MUST import `receive` and `internal` from account 0 as active descriptors and skip ones with no output type. | `test/functional/wallet_signer.py` |
| WK-805 | Process execution MUST go through the launcher's exec broker (the wallet process never execs, per the plan). Core has no timeout and there is none: a call ends when the signer does, when its asker is gone, or when the launcher stops (`07` LA-128). | probe:signer-io, the tests of `rbw-launcher-core` |
| WK-806 | `walletdisplayaddress` MUST pass the PUBLIC inferred descriptor and check the echoed address. | `test/functional/wallet_signer.py` |
| WK-807 | What a signer writes MUST be parsed by the process that asked and by no other, and MUST be refused where it would take more than its bounds (8.3). | the tests of `rbw-rpc-util`, of `rbw-util` and of `rbw-wallet` with a hostile signer |
| WK-808 | A PSBT a signer returns MUST be of the transaction it was sent (`06` SE-033). Another one is `EXTERNAL_SIGNER_FAILED`. Only the conformance build takes another (`07` §8). | the tests of `rbw-rpc-util` and of `rbw-wallet` |
| WK-809 | A signer MUST be given a PSBT of version 0, of the same transaction, and what it returns MUST get the version, the flags and the inputs' lock times that the PSBT had before. Core sends the version it has, by default 2 since release 32 (`core:doc/release-notes.md:139-142`). HWI 3.2.0, the newest release, misreads that one: it has the device sign a transaction of version 1 with lock time 0 (mended in HWI's pull request 830, not released yet). Core sends what comes back, with neither the lock time nor the version that its wallet chose or the caller asked for; here WK-808 refuses it. Version 0 is what every signer has been given before. | the tests of `rbw-psbt`, of `rbw-rpc-util` and of `rbw-wallet` with a signer that is wrong in the same way |

### 8.3 How it is built

| What | Where |
|---|---|
| the command line of a call, the program, the texts of a run that fails (`execve failed: …`, `RunCommandParseJSON error: …`) | `rbw-launcher-core`, `signer.rs`; `07` LA-121, LA-125, LA-128 |
| the request and the reply, and the link they go over | `rbw-signerlink` |
| `ExternalSigner`: what is read out of a reply, and every check of 8.1 after the run | `rbw-rpc-util`, `external_signer.rs` |
| `enumeratesigners` | `rbw-util` |
| creation, signing, `walletdisplayaddress` | `rbw-wallet`, `wallet/signer.rs` |

- **`enumeratesigners` is `rbw-util`'s.** It needs no wallet, it must work with `-disablewallet` and before one is loaded, and it
  parses what an untrusted program wrote. `rbw-util` has no wallet, no file and no path, and parses such things already. The edge faces
  the network and holds the credentials, and the launcher runs programs: neither should.
- **The command in an error text.** Core's texts of `Enumerate` and of a program that fails have the command in them, and
  clients see it, as with Core. The launcher puts together the texts of a program that fails. Those of `Enumerate` depend on what the signer wrote,
  which the launcher does not read: the reply to `enumerate`, and no other, therefore carries the command along with the line. No configuration
  of a process carries it, so a process that is never asked about a signer is never told the command.
- **A wallet's managers.** Which of them are a signer's is not a type but a set of descriptor ids beside them: those made for a signer, and,
  in a wallet with the flag, all that were in the file when it was loaded (`core:src/wallet/wallet.cpp:3625-3634`). Until
  the wallet is loaded again a descriptor imported into such a wallet is an ordinary one, as in Core. Each manager of a signer's asks
  it again while an input is unsigned, as in Core.
- **The wallet's lock** is held while the signer works, as `cs_wallet` is in Core.
- **Errors.** An exception is -1 with Core's text, a wrong JSON type is -3, as everywhere (`core:src/rpc/server.cpp:889-894`);
  `enumeratesigners` makes both -1 (`core:src/rpc/external_signer.cpp:56-64`).
- **Bounds**, which Core does not have. The signer's standard output 128 MiB and its standard error 16 MiB, of both of which the first line is kept; a
  request 64 MiB, the descriptor in one 128 KiB; a reply's document 100000 commas and opening brackets; each text of the signer's
  that goes into an error 1 MiB.
- **The log.** Core logs why a signer did not sign, with the fingerprint, the PSBT or the signer's words
  (`core:src/wallet/external_signer_scriptpubkeyman.cpp:108-111`). The line here is `Failed to sign: ` and one of six fixed
  reasons (`06` SE-001).
- **Where Core dereferences a null provider** in `DisplayAddress` the answer is an internal error.

---

## RPC → section

| RPC | Sections |
|---|---|
| `createwallet` | 3.2, 3.3, 5, 8.1 |
| `getwalletinfo` (key fields) | 3.1, 4, 5 |
| `importdescriptors` | 1.3, 1.4, 3.6, 3.7 |
| `listdescriptors` | 1.4, 3.5 |
| `gethdkeys`, `createwalletdescriptor`, `addhdkey`, `derivehdkey`, `exportwatchonlywallet` | 1.4, 3.5 |
| `getdescriptorinfo`, `deriveaddresses` | 1.3, 1.4, 7.10 (WK-709) |
| `createmultisig` (`descriptor` field) | 1.4, 1.6 |
| `getaddressinfo`, `listunspent` (`desc`, `parent_desc(s)`, HD fields) | 1.4, 1.6, 4 |
| `getnewaddress`, `getrawchangeaddress`, `keypoolrefill` | 4 |
| `walletpassphrase`, `walletpassphrasechange`, `walletlock`, `encryptwallet` | 5 |
| `signrawtransactionwithwallet`, `signrawtransactionwithkey` | 6.1-6.4 |
| `signmessage`, `verifymessage`, `signmessagewithprivkey` | 6.5 |
| `walletprocesspsbt`, `walletcreatefundedpsbt`, `psbtbumpfee` | 6, 7 |
| `send`, `sendall` (PSBT path) | 7.1, 7.7, 8.1 |
| `createpsbt`, `converttopsbt`, `decodepsbt`, `combinepsbt`, `finalizepsbt`, `joinpsbts`, `analyzepsbt`, `utxoupdatepsbt`, `descriptorprocesspsbt` | 7 |
| `enumeratesigners`, `walletdisplayaddress` | 8 |

## Facts to confirm on the 32.1 binary

All probes run on regtest, against throwaway wallets the probe itself creates, with the pinned `bitcoind` 32.1.
Generated keys stay inside the probe; reports record shapes, booleans, hashes and error texts, never key material.

| Probe | Run | Record |
|---|---|---|
| probe:apostrophe-mixed | Create a blank private-keys wallet. Import a ranged `wpkh` whose origin uses `'`, whose key path mixes `'` and `h`, and whose wildcard is `*h`. Re-import the same descriptor with all `h` and a wider range. Call `listdescriptors` and `getdescriptorinfo` on the input. | Which marker each output uses at origin, path and wildcard; whether the second import updated (no new entry) and the stored string kept the first spelling (via `bitcoin-wallet dump` on the throwaway wallet, descriptor rows only) |
| probe:db-string-form | Same wallet: dump the descriptor records. | That the stored string equals `getdescriptorinfo.descriptor` (PUBLIC) plus checksum, and not the `listdescriptors` form |
| probe:compat-id | Same wallet: compute sha256 of the COMPAT string with checksum, with our printer. | Equality with the record's id; repeat with a `wsh(<miniscript>)` descriptor using `'` |
| probe:getdescriptorinfo-checksum | `getdescriptorinfo` on one descriptor spelled with `'` and with `h`, and on a private-key input. | That `checksum` is of the input, `descriptor` is PUBLIC, and private keys are replaced |
| probe:checksum-charset | `getdescriptorinfo` on strings with a character outside `INPUT_CHARSET` and with two `#`. | The exact error texts |
| probe:import-order | One request per row of 3.6, each built to fail at its row and no earlier. | Code and text per row; the `warnings` present on failed requests |
| probe:import-timestamp-partial | A batch of a valid request followed by one without `timestamp`. | -3 for the call, and whether the first descriptor is in `listdescriptors` afterwards |
| probe:unknown-flag | Not runnable through RPC (needs a hand-edited flag); confirm with `bitcoin-wallet` on a copy of a throwaway wallet. | Load behaviour for an unknown bit 31 and bit 36 |
| probe:locked-topup | Encrypted default wallet, locked: receive to an address near the end of the pool. | That `next_index` advances and the pool refills while locked |
| probe:keypool-counts | Fresh default wallet, `-keypool` unset; then `-keypool=0`. | `keypoolsize`, `keypoolsize_hd_internal` (expected 4000/4000, then 4/4) |
| probe:relock-timer | `walletpassphrase` with timeout 0, then twice in a row with 60 then 2 seconds; `walletpassphrase` with timeout 200000000. | Lock state over time, `unlocked_until`, and that no -17 occurs |
| probe:verifymessage-header | `verifymessage` with a valid signature whose header byte is rewritten to a value below 27 and above 34. | true/false/error per header value |
| probe:psbt-v0-version-field | `decodepsbt` then `combinepsbt` of a v0 PSBT that carries an explicit `VERSION 0` field. | Whether the field survives re-serialization |
| probe:no-forward | Run the WK-709 RPCs through our front with the node's `--api-log` on. | That no such call reaches the node log |
| probe:signer-io | Mock signer that prints two lines, exits non-zero, sleeps, returns `"error": null`. | Core's handling of each |

## Unverified

- The commit id `f0de87f04062` from the brief: the tree has no `.git` directory. Only the version strings were
  checked (`core:CMakeLists.txt:30-34`, `core:doc/release-notes.md`).
- Byte equality of RFC6979 nonces between libsecp256k1 in `secp256k1-sys` 0.10.1 and Core's `src/secp256k1`. The
  grind loops were compared, not the nonce functions. Covered by the WK-601 differential.
- That a null `aux_rand` and 32 zero bytes give identical Schnorr signatures in the vendored libsecp256k1. The masking
  code was read; the precomputed `ZERO_MASK` constant was not recomputed.
- The details of `musig()` aggregation and the synthetic xpub (BIP 328/390 conformance) beyond
  `core:src/script/descriptor.cpp:638-852` as summarised; `wallet_musig.py` was not read.
- The comparison operators that order `m_xpubs`, `hd_keypaths` and proprietary entries were located
  (`core:src/script/keyorigin.h:19`, `psbt.h:107`), not read.
- `DecodeBase64` strictness (whitespace, padding) as used by `decodepsbt` and `verifymessage`. Not read.
- The exact cipher, KDF iteration count and record layout behind encryption. Out of scope here (05).
- `listtransactions` uses `PushParentDescriptors` for `parent_descs`: taken from the helper's role, the call site
  was not read.
- External-signer behaviour of real devices (HWI). Only Core's side was read.
