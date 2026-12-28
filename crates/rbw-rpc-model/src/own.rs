//! The methods that Bitcoin Core does not have: what Bitcoin-Qt reads and writes in its wallet without an RPC, for a graphical
//! interface that has only RPCs (`spec/08-gui.md` section 7).
//!
//! They are found by name like Core's, and checked by the same rules. They are in no list: not in [`crate::methods`], in
//! `help` without an argument, in the argument map or in the OpenRPC document, which are Core's. `help <name>` knows them,
//! as it knows Core's hidden methods.

use crate::table::{Arg, ArgKind, Method, Owner};

const fn arg(names: &'static str, kind: ArgKind) -> Arg {
    Arg {
        names,
        kind,
        optional: false,
        hidden: false,
        skip_type_check: false,
        also_positional: false,
        members: &[],
    }
}

const fn wallet(name: &'static str, args: &'static [Arg], help: &'static str) -> Method {
    Method {
        name,
        category: "hidden",
        owner: Owner::Wallet,
        milestone: None,
        args,
        help,
    }
}

/// In the order of their names.
static OWN_METHODS: [Method; 5] = [
    wallet(
        "rbw_deleteaddressbookentry",
        &[arg("address", ArgKind::Str)],
        "rbw_deleteaddressbookentry \"address\"\n\
         \n\
         Takes an address that was paid to, or is to be, out of the address book, with its label.\n\
         A receiving address cannot be taken out.\n\
         This is not a method of Bitcoin Core.\n\
         \n\
         Arguments:\n\
         1. address    (string, required) The address.\n\
         \n\
         Result:\n\
         null    (json null)\n",
    ),
    wallet(
        "rbw_gettxdetails",
        &[arg("txid", ArgKind::StrHex)],
        "rbw_gettxdetails \"txid\"\n\
         \n\
         What the wallet knows of one of its transactions and gettransaction does not say.\n\
         This is not a method of Bitcoin Core.\n\
         \n\
         Arguments:\n\
         1. txid    (string, required) The transaction id\n\
         \n\
         Result:\n\
         {                                     (json object)\n\
         \x20 \"credit\" : n,                       (numeric) What the outputs of the wallet have in BTC, nothing while a coinbase is immature\n\
         \x20 \"debit\" : n,                        (numeric) What the inputs of the wallet had in BTC\n\
         \x20 \"change\" : n,                       (numeric) What the outputs that are change have in BTC\n\
         \x20 \"txin_is_mine\" : [                  (json array) For each input, whether it spends a coin of the wallet\n\
         \x20   true|false,                       (boolean)\n\
         \x20   ...\n\
         \x20 ],\n\
         \x20 \"txout_is_mine\" : [                 (json array) For each output, whether it is the wallet's\n\
         \x20   true|false,                       (boolean)\n\
         \x20   ...\n\
         \x20 ],\n\
         \x20 \"txout_is_change\" : [               (json array) For each output, whether it is change\n\
         \x20   true|false,                       (boolean)\n\
         \x20   ...\n\
         \x20 ],\n\
         \x20 \"txout_address_is_mine\" : [         (json array) For each output, whether it has an address and that is the wallet's\n\
         \x20   true|false,                       (boolean)\n\
         \x20   ...\n\
         \x20 ],\n\
         \x20 \"inputs\" : [                        (json array) For each input the output that it spends, as far as the wallet knows it\n\
         \x20   {                                 (json object)\n\
         \x20     \"amount\" : n,                   (numeric, optional) Its value in BTC\n\
         \x20     \"address\" : \"str\",              (string, optional) Its address, when it has one\n\
         \x20     \"is_mine\" : true|false          (boolean) Whether it was the wallet's\n\
         \x20   },\n\
         \x20   ...\n\
         \x20 ],\n\
         \x20 \"from\" : \"str\",                     (string, optional) The sender that is stored with it\n\
         \x20 \"message\" : \"str\",                  (string, optional) The message that is stored with it\n\
         \x20 \"messages\" : [                      (json array) The messages of the payment requests that it paid\n\
         \x20   \"str\",                            (string)\n\
         \x20   ...\n\
         \x20 ],\n\
         \x20 \"payment_requests\" : [              (json array) The BIP 70 payment requests that it paid\n\
         \x20   \"hex\",                            (string)\n\
         \x20   ...\n\
         \x20 ],\n\
         \x20 \"confirmations\" : n,                (numeric) How deep it is in the chain, less than nothing when it is in conflict with it\n\
         \x20 \"block_height\" : n,                 (numeric, optional) The height of its block, or of the one that it is in conflict with\n\
         \x20 \"blocks_to_maturity\" : n,           (numeric) After how many blocks a coinbase can be spent\n\
         \x20 \"in_mempool\" : true|false,          (boolean) Whether it is in the mempool\n\
         \x20 \"is_trusted\" : true|false,          (boolean) Whether it counts for the balance that can be spent\n\
         \x20 \"is_abandoned\" : true|false,        (boolean) Whether abandontransaction took it\n\
         \x20 \"can_abandon\" : true|false,         (boolean) Whether abandontransaction takes it\n\
         \x20 \"can_bump\" : true|false             (boolean) Whether its fee can be raised\n\
         }\n",
    ),
    wallet(
        "rbw_listreceiverequests",
        &[],
        "rbw_listreceiverequests\n\
         \n\
         The payment requests that are stored in the wallet, as Bitcoin-Qt stores them.\n\
         This is not a method of Bitcoin Core.\n\
         \n\
         Result:\n\
         [           (json array)\n\
         \x20 \"hex\",    (string) A request\n\
         \x20 ...\n\
         ]\n",
    ),
    wallet(
        "rbw_setreceiverequest",
        &[
            arg("address", ArgKind::Str),
            arg("id", ArgKind::Str),
            arg("value", ArgKind::StrHex),
        ],
        "rbw_setreceiverequest \"address\" \"id\" \"value\"\n\
         \n\
         Stores a payment request in the wallet, as Bitcoin-Qt stores it, or takes it out.\n\
         This is not a method of Bitcoin Core.\n\
         \n\
         Arguments:\n\
         1. address    (string, required) The address of the wallet that the request is for\n\
         2. id         (string, required) The number of the request\n\
         3. value      (string, required) The request, or nothing to take it out\n\
         \n\
         Result:\n\
         true|false    (boolean) Whether it was written\n",
    ),
    wallet(
        "rbw_settxmessages",
        &[arg("txid", ArgKind::StrHex), arg("messages", ArgKind::Arr)],
        "rbw_settxmessages \"txid\" [\"message\",...]\n\
         \n\
         Stores with a transaction of the wallet the messages of the payment requests that it paid, in the place of those it has.\n\
         This is not a method of Bitcoin Core.\n\
         \n\
         Arguments:\n\
         1. txid             (string, required) The transaction id\n\
         2. messages         (json array, required) The messages\n\
         \x20    [\n\
         \x20      \"message\",    (string)\n\
         \x20      ...\n\
         \x20    ]\n\
         \n\
         Result:\n\
         null    (json null)\n",
    ),
];

/// The methods of our own, in the order of their names.
pub fn own_methods() -> &'static [Method] {
    &OWN_METHODS
}
