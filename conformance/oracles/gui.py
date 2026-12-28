#!/usr/bin/env python3
"""The GUI beside real nodes (spec/09 CF-100): one build of it shows ours, node 0, and the Bitcoin Core 32.1 release,
node 1, and what it shows is held against what the same node says to `bitcoin-cli`.

The GUI is the whole program in a window that nobody sees, and this script is its user: it says what to click and what
to type, and reads every text that is in the window then (gui/crates/rbw-gui/src/live.rs, a test of the GUI's crate that
lab_gate.sh builds; its path is in RBW_GUI_TESTS). How Bitcoin-Qt writes a value is written down here once more, from
Core's source and not from the GUI's.

Run by conformance/harness/run_oracle.py with Core's framework on the path, never on a workstation:

    lab_gate.sh oracles <work dir> gui.py
"""
import json
import os
import re
import socket
import subprocess
import time
from pathlib import Path

from probes import ProbesTest

TEST = "live::a_user_beside_a_real_node"
# A place whose clocks nobody here has, so that a time that is not local shows.
ZONE = "IST-5:30"
SIZE = (1200, 900)
# Where the symbol for the connections is, from the window's right and lower edge.
SYMBOL = (46, 12)
PATIENCE = 60
MINUTE, HOUR, DAY, WEEK, YEAR = 60, 3600, 86400, 7 * 86400, 31556952


# -- how Bitcoin-Qt writes it (core:src/qt/guiutil.cpp, rpcconsole.cpp) ------------------------------------------

def calendar(seconds):
    """`QDateTime::toString()`."""
    at = time.localtime(seconds)
    return time.strftime("%a %b ", at) + str(at.tm_mday) + time.strftime(" %H:%M:%S %Y", at)


def size(count):
    for unit, name in ((10 ** 9, "GB"), (10 ** 6, "MB"), (10 ** 3, "kB")):
        if count >= unit:
            return f"{count // unit} {name}"
    return f"{count} B"


def memory(used, limit):
    cut = f"{used / 1e6:.2f} MB" if used >= 10 ** 6 else f"{used / 1e3:.2f} kB"
    return f"{cut} / {limit / 1e6:.2f} MB"


def duration(seconds):
    parts = ((seconds // DAY, "d"), (seconds % DAY // HOUR, "h"), (seconds % HOUR // MINUTE, "m"),
             (seconds % MINUTE, "s"))
    return " ".join(f"{count} {unit}" for count, unit in parts if count) or "0 s"


def about(count, unit):
    return f"{count} {unit}{'' if count == 1 else 's'}"


def behind(seconds):
    if seconds >= YEAR:
        return f"{about(seconds // YEAR, 'year')} and {about(seconds % YEAR // WEEK, 'week')}"
    for least, unit, name in ((2 * WEEK, WEEK, "week"), (2 * DAY, DAY, "day"), (2 * HOUR, HOUR, "hour"),
                              (MINUTE, MINUTE, "minute")):
        if seconds >= least:
            return about(seconds // unit, name)
    return about(seconds, "second")


def ping(peer, name):
    millis = int(round(float(peer[name]) * 1e6)) // 1000 if peer.get(name) else None
    return "N/A" if millis is None else f"{millis} ms"


def since(then):
    """How long ago that was, while the window's clock may be a little behind."""
    if not then:
        return {"Never"}
    ago = int(time.time()) - then
    return {duration(max(ago - late, 0)) for late in range(-1, 5)}


def agreed(flag):
    return "N/A" if flag is None else "Yes" if flag else "No"


NETWORKS = {"not_publicly_routable": "Unroutable", "ipv4": "IPv4", "ipv6": "IPv6"}
KINDS = {"inbound": "Inbound", "manual": "Outbound Manual", "outbound-full-relay": "Outbound Full Relay",
         "block-relay-only": "Outbound Block Relay"}


def height(count):
    return str(count) if count is not None and count > -1 else "Unknown"


def detail(peer):
    """What the window says of a peer (core:src/qt/rpcconsole.cpp:1154-1235)."""
    ways = [way for way, key in (("To", "bip152_hb_to"), ("From", "bip152_hb_from")) if peer.get(key)]
    shown = {
        "Permissions": " & ".join(peer["permissions"]) or "N/A",
        "Direction/Type": KINDS[peer["connection_type"]],
        "Transport": peer["transport_protocol_type"],
        "Network": NETWORKS[peer["network"]],
        "Version": str(peer["version"]) if peer["version"] else "N/A",
        "User Agent": peer["subver"] or "N/A",
        "Services": ", ".join(peer["servicesnames"]) or "None",
        "Transaction Relay": agreed(peer.get("relaytxes")),
        "High Bandwidth": "/".join(ways) or "No",
        "Synced Headers": height(peer.get("synced_headers")),
        "Synced Blocks": height(peer.get("synced_blocks")),
        "Connection Time": since(peer["conntime"]),
        "Last Block": since(peer["last_block"]),
        "Last Transaction": since(peer["last_transaction"]),
        "Last Send": since(peer["lastsend"]),
        "Last Receive": since(peer["lastrecv"]),
        "Sent": size(peer["bytessent"]),
        "Received": size(peer["bytesrecv"]),
        "Ping Time": ping(peer, "pingtime"),
        "Ping Wait": ping(peer, "pingwait"),
        "Min Ping": ping(peer, "minping"),
        "Time Offset": f"{peer['timeoffset']} s" if "timeoffset" in peer else "N/A",
        "Mapped AS": str(peer.get("mapped_as") or "N/A"),
        "Address Relay": agreed(peer.get("addr_relay_enabled")),
        "Addresses Processed": str(peer.get("addr_processed", "N/A")),
        "Addresses Rate-Limited": str(peer.get("addr_rate_limited", "N/A")),
    }
    if peer["transport_protocol_type"] == "v2" and peer.get("session_id"):
        shown["Session ID"] = peer["session_id"]
    return shown


# -- the window ------------------------------------------------------------------------------------------------

def bare(text):
    """Without the spaces, for a line that is too long is broken at one."""
    return "".join(text.split())


class Window:
    def __init__(self, test, node, name):
        self.folder = Path(test.options.tmpdir) / f"gui-{name}"
        self.folder.mkdir()
        user = self.folder / "user"
        self.log = self.folder / "log"
        listener = socket.socket(socket.AF_UNIX)
        listener.bind(str(user))
        listener.listen(1)
        listener.settimeout(PATIENCE)
        env = {"PATH": os.environ["PATH"], "HOME": str(self.folder), "XDG_CONFIG_HOME": str(self.folder / "config"),
               "TZ": ZONE, "RBW_GUI_USER": str(user), "RUST_BACKTRACE": "1"}
        with open(self.log, "wb") as log:
            self.process = subprocess.Popen(
                [os.environ["RBW_GUI_TESTS"], TEST, "--exact", "--ignored", "--nocapture"],
                env=env, cwd=self.folder, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT)
        try:
            wire = listener.accept()[0]
        except TimeoutError:
            raise AssertionError(f"the window did not open: {self.end()}") from None
        wire.settimeout(PATIENCE)
        self.wire = wire.makefile("rw", encoding="utf-8")
        self.node, self.all = node, []
        # The chain and the port are in the node's configuration file.
        self.do("open", f"-rbwgui-attach={node.datadir_path}")
        self.do("size", *SIZE)

    def do(self, *line):
        """The user does this. What the window shows then is in `seen`."""
        self.wire.write(json.dumps([str(word) for word in line]) + "\n")
        self.wire.flush()
        answer = self.wire.readline()
        if not answer:
            raise AssertionError(f"the program broke at {line}: {self.end()}")
        self.all.append(answer)
        self.seen = json.loads(answer)
        if "wrong" in self.seen:
            raise AssertionError(f"{line}: {self.seen['wrong']}")

    def end(self):
        self.process.kill()
        self.process.wait()
        return " | ".join(self.log.read_text(errors="replace").splitlines()[-12:])

    def close(self):
        """The user is gone, and so is the window: the test is over, and it passed."""
        self.wire.close()
        status = self.process.wait(PATIENCE)
        return [] if status == 0 else [f"it ended with {status}: {self.end()}"]

    def texts(self):
        return [text for text, *_ in self.seen["texts"]]

    def has(self, text):
        return text in self.texts()

    def says(self, text):
        """Whether these words are there, on however many lines."""
        return bare(text) in bare("".join(self.texts()))

    def value(self, label):
        """What is written beside this label: the last one, for the detail of a peer is after the table."""
        texts = self.seen["texts"]
        labels = [place for text, *place in texts if text == label]
        if not labels:
            return None
        left, top, width, tall = labels[-1]
        middle = top + tall / 2
        beside = [(x, y, y + h, text) for text, x, y, w, h in texts if x >= left + width]
        here = [x for x, start, end, _ in beside if start <= middle <= end]
        if not here:
            return ""
        # The label is at the middle of a value of several lines, which have no space between them as two values have.
        lines = sorted((start, end, text) for x, start, end, text in beside if abs(x - min(here)) <= 1)
        first = last = next(at for at, (start, end, _) in enumerate(lines) if start <= middle <= end)
        while first > 0 and lines[first][0] - lines[first - 1][1] < 1.5:
            first -= 1
        while last + 1 < len(lines) and lines[last + 1][0] - lines[last][1] < 1.5:
            last += 1
        return "".join(text for *_, text in lines[first:last + 1])

    def row(self, text):
        """The cells of the table's row that has this one."""
        texts = self.seen["texts"]
        tops = [y for written, x, y, w, h in texts if written == text]
        cells = [(x, written) for written, x, y, w, h in texts if tops and y == tops[0]]
        return [written for _, written in sorted(cells)]

    def until(self, wrong, seconds=PATIENCE):
        """Time goes by until nothing is wrong any more, or what still is at the end."""
        end = time.monotonic() + seconds
        while (problems := wrong()) and time.monotonic() < end:
            self.do("wait", 300)
        return problems

    def shows(self, expected, seconds=PATIENCE):
        """Until it says all of that beside the labels. The node is asked anew each time."""
        def wrong():
            problems = []
            for label, wanted in expected().items():
                wanted = wanted if isinstance(wanted, set) else {wanted}
                shown = self.value(label)
                if shown is None or bare(shown) not in {bare(one) for one in wanted}:
                    problems.append(f"{label}: shown {shown!r}, not one of {sorted(wanted)}")
            return problems
        return self.until(wrong, seconds)


# -- what the user does ----------------------------------------------------------------------------------------

class GuiTest(ProbesTest):
    def set_test_params(self):
        super().set_test_params()
        os.environ["TZ"] = ZONE
        time.tzset()

    def offers(self, node, method):
        """Whether the node has this method, as far as its own list says."""
        return re.search(rf"^{method}\b", node.help(), re.M) is not None

    def first_hours(self, window):
        """A node that has the first block alone is years behind. The bar below says so, and a click on it says more
        over everything else: by itself that only comes with a wallet, whose balance can be out of date."""
        node = window.node
        genesis = node.getblockheader(node.getblockhash(0))["time"]

        def late():
            return f"{behind(int(time.time()) - genesis)} behind"
        problems = window.until(lambda: [] if window.has(late()) else [f"it does not say {late()!r}"])
        if problems:
            return problems + [f"it says {window.texts()}"]
        if window.has("Hide"):
            problems.append("it says more without a click")
        window.do("click", late())

        def wrong():
            wanted = ("Hide", "Number of blocks left", late())
            problems = [f"{text!r} is not there" for text in wanted if not window.says(text)]
            shown = window.value("Last block time")
            return problems + ([] if shown == calendar(genesis) else [f"Last block time: {shown!r}"])
        problems += window.until(wrong)
        if window.seen["title"] != "rbitcoin-wallet - [regtest]":
            problems.append(f"the title is {window.seen['title']!r}")
        window.do("click", "Hide")
        if window.has("Number of blocks left"):
            problems.append("it does not go away")
        return problems

    def caught_up(self, window):
        """With the first new block the bar is gone."""
        return window.until(lambda: ["it is still behind"] if window.says(" behind") else [])

    def information(self, window):
        node = window.node

        def expected():
            network, chain, pool = node.getnetworkinfo(), node.getblockchaininfo(), node.getmempoolinfo()
            started = int(time.time()) - node.uptime()
            ways = f"(In: {network['connections_in']} / Out: {network['connections_out']})"
            rows = {
                "Client version": "v0.0.1",
                "User Agent": network["subversion"],
                "Datadir": str(node.chain_path),
                "Startup time": {calendar(started + late) for late in (-2, -1, 0, 1, 2)},
                "Name": "regtest",
                "Number of connections": f"{network['connections']} {ways}",
                "Local Addresses": "None",
                "Current block height": str(chain["blocks"]),
                "Last block time": calendar(chain["time"]),
                "Current number of transactions": str(pool["size"]),
            }
            # The stock node counts virtual bytes, and the window calls them so.
            virtual = "Size (virtual bytes)" if node.index == 0 and not self.control else "Memory usage"
            rows[virtual] = memory(pool["usage"], pool["maxmempool"])
            return rows
        window.do("click", "Information")
        return window.shows(expected)

    def client(self, node, *arguments):
        """What `bitcoin-cli` writes."""
        command = [os.environ["BITCOINCLI"], f"-datadir={node.datadir_path}", *arguments]
        done = subprocess.run(command, capture_output=True, text=True, timeout=PATIENCE)
        return done.stdout.strip()

    def console(self, window):
        node, problems = window.node, []
        first = node.getblockhash(0)
        far = self.refusal(node.getblockhash, 100000)
        unknown = self.refusal(node.nosuchmethod)
        lines = [
            ("getblockcount", self.client(node, "getblockcount")),
            ("getblockhash 100", node.getblockhash(100)),
            ("getmempoolinfo", self.client(node, "getmempoolinfo")),
            ("getblockheader(getblockhash(0) true)", self.client(node, "getblockheader", first, "true")),
            ("getblock(getblockhash(0) 1)[tx][0]", node.getblock(first, 1)["tx"][0]),
            ("getblockhash 100000", f"{far['text']} (code {far['code']})"),
            ("nosuchmethod", f"{unknown['text']} (code {unknown['code']})"),
            # This one does not get as far as the console: it is a message over the window
            # (core:src/qt/rpcconsole.cpp:1006-1016).
            ('getblockhash "1', "Error: Invalid command line"),
        ]
        window.do("click", "Console")
        for line, answer in lines:
            window.do("press", "Ctrl+L")
            window.do("write", line)
            # The words that complete the line are in the way of the key.
            window.do("press", "Escape")
            window.do("press", "Enter")
            if not window.says(answer):
                shown = [text for text in window.texts() if text][-30:]
                problems.append(f"{line}: {answer[:200]!r} is not in {shown}")
        window.do("click", "OK")
        # The line is still there; this clears it.
        window.do("press", "Ctrl+L")
        window.do("write", "getblockc")
        words = set(re.findall(r"^(getblockc\w*)", node.help(), re.M))
        shown = {text for text in window.texts() if text.startswith("getblockc") and text != "getblockc"}
        if shown != words:
            problems.append(f"completed with {sorted(shown)}, not {sorted(words)}")
        window.do("press", "Escape")
        return problems

    def traffic(self, window):
        window.do("click", "Network Traffic")

        def expected():
            totals = window.node.getnettotals()
            return {"Received": size(totals["totalbytesrecv"]), "Sent": size(totals["totalbytessent"])}
        return window.shows(expected)

    def peers(self, window):
        node = window.node
        window.do("click", "Peers")
        address = node.getpeerinfo()[0]["addr"]
        problems = window.until(lambda: [] if window.has(address) else ["the peer is not in the table"])
        if problems:
            return problems

        def table():
            peer = node.getpeerinfo()[0]
            inbound = peer["connection_type"] == "inbound"
            kind = "" if inbound else KINDS[peer["connection_type"]].removeprefix("Outbound ")
            wanted = [str(peer["id"]), None, address, "Inbound" if inbound else "Outbound", kind,
                      NETWORKS[peer["network"]], ping(peer, "minping"), size(peer["bytessent"]),
                      size(peer["bytesrecv"]), peer["subver"]]
            shown = window.row(address)[:len(wanted)]
            same = len(shown) == len(wanted) and all(one in (None, two) for one, two in zip(wanted, shown))
            return [] if same else [f"the row is {shown}, not {wanted}"]
        problems = window.until(table)
        window.do("click", address)
        return problems + window.shows(lambda: detail(node.getpeerinfo()[0]))

    def disconnect(self, window):
        node = window.node
        address = node.getpeerinfo()[0]["addr"]
        window.do("click", "Peers")
        window.until(lambda: [] if window.has(address) else ["the peer is not in the table"])
        window.do("right click", address)
        window.do("click above", "Disconnect")
        problems = window.until(lambda: ["the node has the peer still"] if node.getpeerinfo() else [])
        problems += window.until(lambda: ["the window shows it still"] if window.has(address) else [])
        self.connect_nodes(0, 1)
        return problems

    def ban(self, window):
        node = window.node
        address = node.getpeerinfo()[0]["addr"]
        window.do("click", "Peers")
        window.until(lambda: [] if window.has(address) else ["the peer is not in the table"])
        window.do("right click", address)
        window.do("click above", "Ban for 1 hour")
        if not self.offers(node, "setban"):
            window.do("press", "Escape")
            window.do("wait", 1000)
            wrong = [] if node.getpeerinfo() and window.has(address) else ["something was done"]
            return wrong + (["there is a list of banned ones"] if window.has("Banned peers") else [])
        wanted = "127.0.0.1/32"
        problems = window.until(lambda: [] if window.row(wanted) else ["it is not in the window's list"])
        banned = node.listbanned()
        if [ban["address"] for ban in banned] != [wanted]:
            return [*problems, f"the node has {len(banned)} banned addresses"]
        if not 3500 < banned[0]["banned_until"] - time.time() <= 3600:
            problems.append("it is not for an hour")
        if window.row(wanted)[1:2] != [calendar(banned[0]["banned_until"])]:
            problems.append(f"the row is {window.row(wanted)}")
        window.do("right click", wanted)
        window.do("click above", "Unban")
        problems += window.until(lambda: ["it is banned still"] if node.listbanned() else [])
        problems += window.until(lambda: ["the list is there still"] if window.has("Banned peers") else [])
        self.connect_nodes(0, 1)
        return problems

    def switch(self, window):
        """`Disable network activity`, and enable it again."""
        node = window.node
        symbol = (SIZE[0] - SYMBOL[0], SIZE[1] - SYMBOL[1])
        window.do("click", "Information")
        window.do("click at", *symbol)
        window.do("click above", "Disable network activity")
        if not self.offers(node, "setnetworkactive"):
            window.do("press", "Escape")
            return [] if node.getnetworkinfo()["networkactive"] else ["the node is off the network"]
        problems = window.until(lambda: ["it is still on"] if node.getnetworkinfo()["networkactive"] else [])
        problems += window.shows(lambda: {
            "Number of connections": "0 (In: 0 / Out: 0) (Network activity disabled)"})
        window.do("click at", *symbol)
        window.do("click above", "Enable network activity")
        problems += window.until(lambda: [] if node.getnetworkinfo()["networkactive"] else ["it is still off"])
        self.connect_nodes(0, 1)
        return problems

    def about_it(self, window):
        window.do("click", "Help")
        window.do("click above", "About rbitcoin-wallet")
        name = window.node.getnetworkinfo()["subversion"]
        wanted = [f"The node calls itself {name}.", "rbitcoin-wallet version v0.0.1", "do not use it with real funds"]
        problems = [f"{text!r} is not there" for text in wanted if not window.says(text)]
        window.do("press", "Escape")
        return problems

    def stop_and_go(self, window):
        """`stop` in the console, and the node when it is there again, with another cookie."""
        node = window.node
        window.do("click", "Console")
        window.do("press", "Ctrl+L")
        window.do("write", "stop")
        window.do("press", "Escape")
        window.do("press", "Enter")
        node.process.wait(PATIENCE)
        self.ended(node)
        silent = "The node does not answer"
        problems = window.until(lambda: [] if window.says(silent) else ["it does not say that the node is gone"])
        self.again(node)
        problems += window.until(lambda: ["it does not come back"] if window.says(silent) else [])
        return problems + self.information(window)

    def leave(self, window):
        """`Exit`, after which the settings are in the one file that is the program's, and no password is anywhere."""
        window.do("press", "Ctrl+Q")
        problems = [] if window.seen["done"] == ["Exit"] else [f"done: {window.seen['done']}"]
        problems += window.close()
        config = window.folder / "config"
        files = sorted(str(path.relative_to(config)) for path in config.rglob("*") if path.is_file())
        if files != ["rbitcoin-wallet/gui-regtest.json"]:
            problems.append(f"its files are {files}")
        for path in config.rglob("*"):
            if path.stat().st_mode & 0o077:
                problems.append(f"others can read {path.relative_to(config)}")
        said = [*window.all, window.log.read_text(errors="replace"),
                *(path.read_text() for path in config.rglob("*") if path.is_file())]
        if any(cookie in text for cookie in self.cookies for text in said):
            problems.append("the password of a cookie is in what it showed or wrote")
        return problems

    def step(self, window, name, step):
        """One of the things above. The next ones are done whatever it finds."""
        self.log.info(f"{name}: {step}")
        self.note_cookie(window.node)
        try:
            problems = getattr(self, step)(window)
        except Exception as error:
            self.log.exception(f"{name}: {step}")
            problems = [f"it could not be done: {self.clean(repr(error))[:1500]}"]
        self.check(f"{name}: {step}", [self.clean(problem) for problem in problems])

    def run_test(self):
        windows, self.cookies = [], set()
        steps = ("information", "console", "traffic", "peers", "disconnect", "ban", "switch", "about_it", "stop_and_go",
                 "leave")
        for node, name in zip(self.nodes, ("ours", "core")):
            self.note_cookie(node)
            window = Window(self, node, name)
            self.step(window, name, "first_hours")
            windows.append((name, window))
        self.begin()
        for name, window in windows:
            self.step(window, name, "caught_up")
            for step in steps:
                self.step(window, name, step)
                self.note_cookie(window.node)
                self.usual()
        self.finish()

    def note_cookie(self, node):
        path = node.chain_path / ".cookie"
        if path.is_file():
            self.cookies.add(path.read_text().split(":", 1)[1])


if __name__ == "__main__":
    GuiTest(__file__).main()
