"""Finite host model for synthetic EspressoVM receive slots. No wallet or network."""
from dataclasses import dataclass
import re
import sqlite3


@dataclass(frozen=True)
class Request:
    handle: str
    pin: str
    epoch: int
    invoice: str
    sats: int
    network: str = "regtest"
    asset: str = "BTC"


@dataclass(frozen=True)
class Ticket:
    request: Request
    script: str
    expires: int


MAX_SATS = 2_100_000_000_000_000
TTL = 600


@dataclass(frozen=True)
class Output:
    script: str
    sats: int


@dataclass(frozen=True)
class WalletIntent:
    """Trusted local snapshot. The proposed transaction cannot supply these facts."""
    request: Request
    recipient_script: str
    coins: tuple[tuple[str, int], ...]  # synthetic input ID and wallet-known value
    change: Output | None
    fee_cap: int
    expires: int


@dataclass(frozen=True)
class Proposal:
    """Untrusted, complete synthetic payment from the final transaction reader."""
    ticket: Ticket
    inputs: tuple[str, ...]
    outputs: tuple[Output, ...]
    network: str
    asset: str


def _script(s):
    return type(s) is str and re.fullmatch("0020[0-9a-f]{64}", s)


def _amount(n):
    return type(n) is int and 0 < n <= MAX_SATS


def _output(o):
    return type(o) is Output and _script(o.script) and _amount(o.sats)


def _request(r):
    return (type(r) is Request and type(r.handle) is str
            and re.fullmatch(r"\$[a-z][a-z0-9]{2,20}", r.handle)
            and type(r.pin) is str and re.fullmatch("[0-9a-f]{64}", r.pin)
            and type(r.epoch) is int and 0 < r.epoch < 2**63
            and type(r.invoice) is str and re.fullmatch("[0-9a-f]{32}", r.invoice)
            and type(r.network) is str and r.network == "regtest"
            and type(r.asset) is str and r.asset == "BTC" and _amount(r.sats))


def _compare(intent, original, tx, now):
    r = intent.request
    if (type(tx) is not Proposal or type(tx.ticket) is not Ticket
            or not _request(tx.ticket.request) or not _script(tx.ticket.script)
            or type(tx.ticket.expires) is not int or tx.ticket != original
            or type(tx.network) is not str or tx.network != r.network
            or type(tx.asset) is not str or tx.asset != r.asset):
        raise ValueError("ticket or network mismatch")
    if (type(intent.expires) is not int or now >= intent.expires
            or not _script(intent.recipient_script)
            or intent.recipient_script != original.script):
        raise ValueError("recipient approval missing or expired")
    expected = (Output(intent.recipient_script, r.sats),)
    if intent.change is not None:
        if not _output(intent.change) or intent.change.script == intent.recipient_script:
            raise ValueError("invalid change")
        expected += (intent.change,)
    if (type(tx.outputs) is not tuple or len(tx.outputs) != len(expected)
            or not all(map(_output, tx.outputs)) or tx.outputs != expected):
        raise ValueError("outputs differ from approved payment")
    if (type(intent.coins) is not tuple or not intent.coins
            or any(type(c) is not tuple or len(c) != 2 or type(c[0]) is not str
                   or not re.fullmatch("[0-9a-f]{64}", c[0]) or not _amount(c[1])
                   for c in intent.coins)):
        raise ValueError("wallet input metadata missing")
    ids = tuple(k for k, _ in intent.coins)
    if (len(set(ids)) != len(ids) or type(tx.inputs) is not tuple
            or any(type(k) is not str for k in tx.inputs) or tx.inputs != ids):
        raise ValueError("inputs differ from approved payment")
    total = sum(v for _, v in intent.coins)
    fee = total - sum(o.sats for o in expected)
    if (total > MAX_SATS or type(intent.fee_cap) is not int
            or not 0 <= fee <= intent.fee_cap <= MAX_SATS):
        raise ValueError("invalid fee")
    return fee


class Directory:
    """One trusted local writer domain. Every exposed slot is retired forever."""

    def __init__(self, path):
        self.db = sqlite3.connect(path, timeout=10)
        self.db.executescript("""
        CREATE TABLE IF NOT EXISTS contacts(
            handle TEXT PRIMARY KEY, pin TEXT UNIQUE NOT NULL, epoch INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS slots(
            script TEXT PRIMARY KEY, handle TEXT NOT NULL, epoch INTEGER NOT NULL,
            invoice TEXT UNIQUE, sats INTEGER, expires INTEGER, used INTEGER DEFAULT 0);
        CREATE TABLE IF NOT EXISTS admissions(
            coin TEXT PRIMARY KEY, invoice TEXT NOT NULL);
        """)

    def install(self, handle, pin, epoch, scripts):
        """Trusted enrollment input standing in for an authenticated manifest."""
        scripts = tuple(scripts)
        if (not re.fullmatch(r"\$[a-z][a-z0-9]{2,20}", handle)
                or not re.fullmatch(r"[0-9a-f]{64}", pin)
                or type(epoch) is not int or epoch < 1 or not scripts
                or any(not _script(s) for s in scripts)):
            raise ValueError("invalid fixture")
        with self.db as db:
            db.execute("BEGIN IMMEDIATE")
            old = db.execute("SELECT pin,epoch FROM contacts WHERE handle=?", (handle,)).fetchone()
            if old is None and epoch == 1:
                db.execute("INSERT INTO contacts VALUES(?,?,?)", (handle, pin, epoch))
            elif old == (pin, epoch - 1):
                db.execute("UPDATE contacts SET epoch=? WHERE handle=?", (epoch, handle))
            else:
                raise ValueError("pin or sequence mismatch")
            db.executemany("INSERT INTO slots(script,handle,epoch) VALUES(?,?,?)",
                           [(s, handle, epoch) for s in scripts])

    def _check(self, r, now):
        if type(now) is not int or not 0 <= now < 2**63 - TTL or not _request(r):
            raise ValueError("invalid request")
        row = self.db.execute("SELECT pin,epoch FROM contacts WHERE handle=?", (r.handle,)).fetchone()
        if row != (r.pin, r.epoch):
            raise ValueError("unrecognized contact or stale epoch")

    def _existing(self, r, now):
        row = self.db.execute("""SELECT script,handle,epoch,sats,expires,used
            FROM slots WHERE invoice=?""", (r.invoice,)).fetchone()
        if row is None:
            return None
        if row[1:4] != (r.handle, r.epoch, r.sats) or row[5] or not row[4] - TTL <= now < row[4]:
            raise ValueError("conflicting, consumed or expired invoice")
        return Ticket(r, row[0], row[4])

    def reserve(self, r, now):
        with self.db as db:
            db.execute("BEGIN IMMEDIATE")
            self._check(r, now)
            ticket = self._existing(r, now)
            if ticket:
                return ticket
            row = db.execute("""SELECT script FROM slots WHERE handle=? AND epoch=?
                AND invoice IS NULL ORDER BY rowid LIMIT 1""", (r.handle, r.epoch)).fetchone()
            if not row:
                raise ValueError("refill required")
            db.execute("UPDATE slots SET invoice=?,sats=?,expires=? WHERE script=?",
                       (r.invoice, r.sats, now + TTL, row[0]))
            return Ticket(r, row[0], now + TTL)

    def admit(self, intent: WalletIntent, proposal: Proposal, now: int) -> int:
        """Atomically consume a complete synthetic approval. Return only the fee."""
        if type(intent) is not WalletIntent:
            raise ValueError("wallet intent required")
        with self.db as db:
            db.execute("BEGIN IMMEDIATE")
            r = intent.request
            self._check(r, now)
            original = self._existing(r, now)
            if original is None:
                raise ValueError("reservation required")
            fee = _compare(intent, original, proposal, now)
            try:
                db.executemany("INSERT INTO admissions(coin,invoice) VALUES(?,?)",
                               [(coin, r.invoice) for coin in proposal.inputs])
            except sqlite3.IntegrityError as exc:
                raise ValueError("input already admitted") from exc
            db.execute("UPDATE slots SET used=1 WHERE invoice=?", (r.invoice,))
            return fee
