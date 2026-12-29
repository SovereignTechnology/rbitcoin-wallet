//! Who may call: Core's `g_rpcauth`, `CheckUserAuthorized` and `RPCAuthorized`
//! (`core:src/httprpc.cpp:35-36`, `:60-101`), and the whitelist, `g_rpc_whitelist` with its default
//! (`:37-39`, `:314-334`). Requirements: `spec/01-transport.md` TR-020 to TR-027.
//!
//! The credentials arrive in `edge_config` (`rbw_ipc::EdgeConfig`) as (user, salt, hash) triples, those of the plain
//! passwords made by the launcher, so that no password is ever told to this process but by a client. They are taken out
//! of the configuration once, at start, into [`Credentials`], whose `Debug` prints nothing of them. Nothing in this
//! module logs.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use bitcoin_hashes::{HashEngine, HmacEngine, sha256};
use rbw_coreutil::{decode_base64, hex_str, timing_resistant_equal, trim_bytes};
use rbw_ipc::{AuthEntry, WhitelistEntry};

/// The user of the graphical interface that started the launcher ([`Credentials::is_gui`], TR-029).
pub(crate) const GUI_USER: &[u8] = b"__gui__";

/// One entry of `g_rpcauth`: `{user, salt, hash}` (`core:src/httprpc.cpp:295`, `:306`).
struct Entry {
    user: Vec<u8>,
    salt: Vec<u8>,
    hash: Vec<u8>,
}

impl Entry {
    fn of(entry: &AuthEntry) -> Self {
        Self {
            user: entry.user.expose().to_vec(),
            salt: entry.salt.expose().to_vec(),
            hash: entry.hash.expose().to_vec(),
        }
    }
}

/// The lowercase hex of HMAC-SHA256 with the salt's bytes as key and the password as message:
/// `core:src/httprpc.cpp:72-74` and `:291-293`, which is what `core:share/rpcauth/rpcauth.py:20-22`
/// computes.
fn password_hmac(salt: &[u8], pass: &[u8]) -> String {
    let mut engine = HmacEngine::<sha256::HashEngine>::new(salt);
    engine.input(pass);
    hex_str(engine.finalize().as_ref())
}

/// The credentials the edge accepts: Core's `g_rpcauth` (`core:src/httprpc.cpp:36`).
///
/// `Debug` prints the number of entries and nothing else; there is no way to get an entry back out.
pub(crate) struct Credentials {
    entries: Vec<Entry>,
    /// The graphical interface's, which is none of Core's.
    gui: Option<Entry>,
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Credentials({} entries)", self.entries.len())
    }
}

impl Credentials {
    /// Takes the credentials out of the configuration, in Core's order (`core:src/httprpc.cpp:283-312`), which the
    /// launcher has put them in: the cookie's or the `-rpcuser`/`-rpcpassword` pair first, then the `-rpcauth` entries
    /// (TR-023 to TR-025).
    pub(crate) fn new(auth: &[AuthEntry]) -> Self {
        Self {
            entries: auth.iter().map(Entry::of).collect(),
            gui: None,
        }
    }

    /// These, and the entry of the graphical interface that started the launcher (TR-029), if one did.
    pub(crate) fn with_gui(mut self, entry: Option<&AuthEntry>) -> Self {
        self.gui = entry.map(Entry::of);
        self
    }

    /// Port of `CheckUserAuthorized` (`core:src/httprpc.cpp:62-81`), TR-022: every entry is looked
    /// at until one matches; the user names are compared as (configured, given) and the hashes as
    /// (computed, configured), both with `TimingResistantEqual`. The hash is compared as text, so
    /// one configured in upper case never matches. Nothing else here depends on the secret bytes.
    fn check_user_authorized<'a>(
        entries: impl IntoIterator<Item = &'a Entry>,
        user: &[u8],
        pass: &[u8],
    ) -> bool {
        for fields in entries {
            if !timing_resistant_equal(&fields.user, user) {
                continue;
            }
            let hash_from_pass = password_hmac(&fields.salt, pass);
            if timing_resistant_equal(hash_from_pass.as_bytes(), &fields.hash) {
                return true;
            }
        }
        false
    }

    /// Port of `RPCAuthorized` (`core:src/httprpc.cpp:83-101`), TR-021: the value of the
    /// `Authorization` header must start with `Basic ` in exactly that spelling; the rest is
    /// trimmed of Core's whitespace and decoded as base64; the result is split at its first colon
    /// into user and password. Returns the user name when the pair is authorized, `None` for every
    /// failure. The password may hold colons and both parts may be empty or not UTF-8.
    pub(crate) fn rpc_authorized(&self, auth: &[u8]) -> Option<Vec<u8>> {
        let (user, pass) = Self::user_and_password(auth)?;
        Self::check_user_authorized(&self.entries, &user, &pass).then_some(user)
    }

    /// Whether the header holds the graphical interface's user and password. It is asked after
    /// [`Self::rpc_authorized`] has refused: a user of the operator's own who has the same name is that user, with the
    /// whitelist that user has.
    pub(crate) fn is_gui(&self, auth: &[u8]) -> bool {
        self.gui.is_some()
            && Self::user_and_password(auth)
                .is_some_and(|(user, pass)| Self::check_user_authorized(&self.gui, &user, &pass))
    }

    /// The user and the password that an `Authorization` header holds.
    fn user_and_password(auth: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
        let user_pass64 = trim_bytes(auth.strip_prefix(b"Basic ")?);
        // Core's `DecodeBase64` takes bytes; none above 0x7f is in its alphabet, so input that is
        // not UTF-8 fails there as it does here.
        let user_pass = decode_base64(std::str::from_utf8(user_pass64).ok()?)?;
        let colon_pos = user_pass.iter().position(|&c| c == b':')?;
        let (user, pass) = user_pass.split_at(colon_pos);
        Some((user.to_vec(), pass.get(1..).unwrap_or_default().to_vec()))
    }
}

/// Core's `g_rpc_whitelist` and `g_rpc_whitelist_default` (`core:src/httprpc.cpp:37-39`), TR-026.
#[derive(Debug, Default)]
pub(crate) struct Whitelist {
    users: BTreeMap<Vec<u8>, BTreeSet<Vec<u8>>>,
    default: bool,
}

impl Whitelist {
    /// From the configuration. The launcher sends one entry per user, repeated `-rpcwhitelist`
    /// options already intersected (`core:src/httprpc.cpp:315-334`); should a user come twice all
    /// the same, the sets are intersected here as Core does, never joined. A name is bytes as it
    /// stood in the option, the empty name included: Core's split keeps it.
    pub(crate) fn new(entries: &[WhitelistEntry], default: bool) -> Self {
        let mut users: BTreeMap<Vec<u8>, BTreeSet<Vec<u8>>> = BTreeMap::new();
        for entry in entries {
            let new_whitelist: BTreeSet<Vec<u8>> = entry.methods.iter().cloned().collect();
            let whitelist = match users.get(&entry.user) {
                Some(old) => new_whitelist.intersection(old).cloned().collect(),
                None => new_whitelist,
            };
            users.insert(entry.user.clone(), whitelist);
        }
        Self { users, default }
    }

    /// `g_rpc_whitelist.contains(jreq.authUser)` (`core:src/httprpc.cpp:107`).
    pub(crate) fn has_user(&self, user: &[u8]) -> bool {
        self.users.contains_key(user)
    }

    /// Whether a user without a whitelist is refused everything: `g_rpc_whitelist_default`
    /// (`core:src/httprpc.cpp:108`).
    pub(crate) const fn default_deny(&self) -> bool {
        self.default
    }

    /// `g_rpc_whitelist[jreq.authUser].contains(strMethod)` (`core:src/httprpc.cpp:116`, `:145`):
    /// an exact match on the bytes of the method name.
    pub(crate) fn allows(&self, user: &[u8], method: &[u8]) -> bool {
        self.users
            .get(user)
            .is_some_and(|methods| methods.contains(method))
    }
}

#[cfg(test)]
mod tests {
    use std::io::Read as _;

    use super::*;
    use rbw_coreutil::encode_base64;
    use rbw_ipc::Secret;

    fn entry(user: impl Into<Vec<u8>>, salt: &str, hash: &str) -> AuthEntry {
        AuthEntry {
            user: Secret::new(user),
            salt: Secret::new(salt),
            hash: Secret::new(hash),
        }
    }

    /// An entry as the launcher makes one of a plain password, with a salt of 16 bytes in hex.
    fn salted(user: impl Into<Vec<u8>>, password: impl AsRef<[u8]>) -> AuthEntry {
        let salt = "5a".repeat(16);
        let hash = password_hmac(salt.as_bytes(), password.as_ref());
        entry(user, &salt, &hash)
    }

    /// A password as the launcher makes them, 32 bytes in hex, made up when the test runs.
    fn made_up() -> String {
        let mut bytes = [0_u8; 32];
        let mut random = std::fs::File::open("/dev/urandom").unwrap();
        random.read_exact(&mut bytes).unwrap();
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    fn basic(user_pass: &[u8]) -> Vec<u8> {
        format!("Basic {}", encode_base64(user_pass)).into_bytes()
    }

    /// The `-rpcauth` lines of Core's own tests, with their passwords: user, salt, hash, password. The file says where
    /// each is from. It is read when a test runs, so that no program holds a credential of anybody's.
    fn vectors() -> Vec<[String; 4]> {
        let file = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/rpcauth.txt");
        let lines = std::fs::read_to_string(file).unwrap();
        let read = |line: &str| {
            let (entry, password) = line.split_once(' ')?;
            let (user, entry) = entry.split_once(':')?;
            let (salt, hash) = entry.split_once('$')?;
            Some([user, salt, hash, password].map(str::to_owned))
        };
        let lines = lines.lines().filter(|line| !line.starts_with('#'));
        let all: Vec<_> = lines.map(|line| read(line).unwrap()).collect();
        assert_eq!(all.len(), 5);
        all
    }

    #[test]
    fn the_hmac_is_the_one_of_rpcauth_py() {
        for [_, salt, hash, password] in vectors() {
            assert_eq!(password_hmac(salt.as_bytes(), password.as_bytes()), hash);
        }
    }

    /// `core:test/functional/rpc_users.py:73-84` (`test_auth`): the right pair is authorized, and a
    /// wrong password, a wrong user and both wrong are not.
    #[test]
    fn a_pair_is_authorized_only_as_configured() {
        for [user, salt, hash, password] in vectors() {
            let credentials = Credentials::new(&[entry(user.as_str(), &salt, &hash)]);
            let try_pair = |user: &str, password: &str| {
                credentials.rpc_authorized(&basic(format!("{user}:{password}").as_bytes()))
            };
            assert_eq!(try_pair(&user, &password), Some(user.as_bytes().to_vec()));
            assert_eq!(try_pair(&user, &format!("{password}wrong")), None);
            assert_eq!(try_pair(&format!("{user}wrong"), &password), None);
            assert_eq!(
                try_pair(&format!("{user}wrong"), &format!("{password}wrong")),
                None
            );
        }
    }

    /// `core:src/httprpc.cpp:64-79`: all entries are tried, so two entries for one user both work,
    /// and an entry for another user does not get in the way.
    #[test]
    fn every_entry_is_tried() {
        let entries: Vec<AuthEntry> = vectors()
            .into_iter()
            .map(|[user, salt, hash, _]| entry(user, &salt, &hash))
            .collect();
        let credentials = Credentials::new(&entries);
        for [user, _, _, password] in vectors() {
            let header = basic(format!("{user}:{password}").as_bytes());
            assert!(credentials.rpc_authorized(&header).is_some(), "{user}");
        }
        assert_eq!(credentials.rpc_authorized(&basic(b"rt:bitcoin")), None);
        assert_eq!(Credentials::new(&[]).rpc_authorized(&basic(b":")), None);
    }

    /// TR-022: the hash is compared as text (`core:src/httprpc.cpp:74-76`), so an upper-case hash
    /// in `-rpcauth` never matches.
    #[test]
    fn an_upper_case_hash_never_matches() {
        let [user, salt, hash, password] = vectors().remove(0);
        let credentials = Credentials::new(&[entry(user.as_str(), &salt, &hash.to_uppercase())]);
        let header = basic(format!("{user}:{password}").as_bytes());
        assert_eq!(credentials.rpc_authorized(&header), None);
    }

    /// TR-029: the interface's password is good for `__gui__` alone, and only where no entry of the operator's fits.
    #[test]
    fn the_graphical_interface_has_an_entry_of_its_own() {
        let (password, of_the_cookie) = (made_up(), made_up());
        let own = salted("__gui__", &password);
        let cookie = salted("__cookie__", &of_the_cookie);
        let header = |user: &str, pass: &str| basic(format!("{user}:{pass}").as_bytes());
        let good = header("__gui__", &password);

        let credentials = Credentials::new(std::slice::from_ref(&cookie)).with_gui(Some(&own));
        assert!(credentials.is_gui(&good));
        // It is no user of Core's, so nothing that asks for one takes it for one.
        assert_eq!(credentials.rpc_authorized(&good), None);
        for bad in [
            header("__cookie__", &password),
            header("__gui__", &of_the_cookie),
            header("__gui__", ""),
            header("", &password),
            basic(b"__gui__"),
            Vec::new(),
        ] {
            assert!(!credentials.is_gui(&bad));
        }
        assert!(!format!("{credentials:?}").contains(&password));

        // Without an interface there is nobody to be.
        let without = Credentials::new(&[cookie]).with_gui(None);
        for header in [&good, &header("__gui__", ""), &basic(b":")] {
            assert!(!without.is_gui(header));
        }
    }

    /// TR-023: the cookie's password authorizes the user `__cookie__` and nobody else
    /// (`core:src/rpc/request.cpp:86`, `:148-149`; `core:src/httprpc.cpp:284-295`).
    #[test]
    fn the_cookie_is_an_entry_for_the_cookie_user() {
        let cookie = "5ca1ab1e".repeat(8);
        let credentials = Credentials::new(&[salted("__cookie__", &cookie)]);
        let good = basic(format!("__cookie__:{cookie}").as_bytes());
        assert_eq!(
            credentials.rpc_authorized(&good),
            Some(b"__cookie__".to_vec())
        );
        for bad in [
            format!("__cookie__:{cookie}0"),
            format!("__cookie__:{}", &cookie[1..]),
            format!("cookie:{cookie}"),
            "__cookie__:".to_owned(),
            format!(":{cookie}"),
        ] {
            assert_eq!(credentials.rpc_authorized(&basic(bad.as_bytes())), None);
        }
    }

    /// `core:src/httprpc.cpp:85-98`, and the cases of
    /// `core:test/functional/interface_http.py:495-509` (`check_malformed_auth_headers`).
    #[test]
    fn the_header_is_parsed_as_core_parses_it() {
        let every_byte: Vec<u8> = (0..=u8::MAX).collect();
        let credentials = Credentials::new(&[
            salted("u", ["p", "w", ""].join(":")),
            salted("", String::new()),
            salted(b"b\xffin", &every_byte),
        ]);
        let ok = |header: &[u8]| credentials.rpc_authorized(header);

        // The password is everything after the first colon.
        assert_eq!(ok(&basic(b"u:p:w:")), Some(b"u".to_vec()));
        // Core's trim around the base64: space, tab, LF, VT, FF, CR.
        let b64 = encode_base64(b"u:p:w:");
        assert_eq!(
            ok(format!("Basic  \t\n\x0b\x0c\r{b64}\r\n ").as_bytes()),
            Some(b"u".to_vec())
        );
        // An empty user with an empty password is a pair like any other.
        assert_eq!(ok(b"Basic Og=="), Some(Vec::new()));
        // Neither part has to be text.
        assert_eq!(
            ok(&basic(&[b"b\xffin:", every_byte.as_slice()].concat())),
            Some(b"b\xffin".to_vec())
        );

        let with_prefix = |prefix: &[u8]| [prefix, b64.as_bytes()].concat();
        let refused: Vec<Vec<u8>> = vec![
            // `check_malformed_auth_headers`
            b"Bearer sometoken123".to_vec(),
            b"Digest username=\"user\", realm=\"test\"".to_vec(),
            b"Basic !!!notbase64!!!".to_vec(),
            basic(b"nocolon"),
            b"Basic ".to_vec(),
            // the prefix is matched exactly
            with_prefix(b"basic "),
            with_prefix(b"BASIC "),
            with_prefix(b" Basic "),
            with_prefix(b"Basic\t"),
            with_prefix(b"Basic"),
            Vec::new(),
            b"Basic".to_vec(),
            // base64 that is not base64: a space inside, a stray pad, a byte above 0x7f
            b"Basic dTpw Onc6".to_vec(),
            b"Basic dTpwOnc6=".to_vec(),
            b"Basic dTpw\xffOnc6".to_vec(),
            // a wrong password, and the right one under another user
            basic(b"u:p"),
            basic(b"v:p:w:"),
        ];
        for header in &refused {
            assert_eq!(ok(header), None, "{:?}", String::from_utf8_lossy(header));
        }
    }

    #[test]
    fn debug_prints_no_credential() {
        let [user, salt, hash, _] = vectors().remove(0);
        let cookie = salted("__cookie__", "c00c1e".repeat(8));
        let credentials = Credentials::new(&[cookie, entry(user, &salt, &hash)]);
        assert_eq!(format!("{credentials:?}"), "Credentials(2 entries)");
    }

    fn whitelist_entry(user: &str, methods: &[&str]) -> WhitelistEntry {
        WhitelistEntry {
            user: user.as_bytes().to_vec(),
            methods: methods.iter().map(|m| m.as_bytes().to_vec()).collect(),
        }
    }

    /// `core:src/httprpc.cpp:107-116`: a user has a whitelist or has none, and a method is in it
    /// by its exact bytes. The sets are those `core:test/functional/rpc_whitelist.py:43-59` gives
    /// its users, as the launcher hands them over.
    #[test]
    fn a_whitelist_is_per_user_and_exact() {
        let whitelist = Whitelist::new(
            &[
                whitelist_entry("user1", &["getbestblockhash", "getblockcount", ""]),
                whitelist_entry("user2", &["getblockcount"]),
                whitelist_entry("strangedude", &[""]),
                whitelist_entry("strangedude2", &[]),
            ],
            false,
        );
        assert!(!whitelist.default_deny());
        assert!(whitelist.has_user(b"user1"));
        assert!(whitelist.has_user(b"strangedude2"));
        assert!(!whitelist.has_user(b"strangedude6"));
        assert!(!whitelist.has_user(b"User1"));

        assert!(whitelist.allows(b"user1", b"getblockcount"));
        assert!(whitelist.allows(b"user1", b"getbestblockhash"));
        assert!(whitelist.allows(b"user1", b""));
        assert!(!whitelist.allows(b"user1", b"getnetworkinfo"));
        assert!(!whitelist.allows(b"user1", b"GetBlockCount"));
        assert!(!whitelist.allows(b"user1", b"getblockcount "));
        assert!(!whitelist.allows(b"user2", b"getbestblockhash"));
        assert!(whitelist.allows(b"strangedude", b""));
        assert!(!whitelist.allows(b"strangedude", b"getblockcount"));
        assert!(!whitelist.allows(b"strangedude2", b""));
        assert!(!whitelist.allows(b"strangedude6", b"getblockcount"));

        assert!(Whitelist::new(&[], true).default_deny());
    }

    /// `core:src/httprpc.cpp:326-331` and `core:test/functional/rpc_whitelist.py:53-55`,
    /// `:88-89` ("Test overwrite"): a second entry for a user narrows the first.
    #[test]
    fn a_repeated_user_is_intersected() {
        let whitelist = Whitelist::new(
            &[
                whitelist_entry("strangedude4", &["getblockcount", "", "getbestblockhash"]),
                whitelist_entry("strangedude4", &["getblockcount"]),
            ],
            false,
        );
        assert!(whitelist.allows(b"strangedude4", b"getblockcount"));
        assert!(!whitelist.allows(b"strangedude4", b"getbestblockhash"));
        assert!(!whitelist.allows(b"strangedude4", b""));
    }
}
