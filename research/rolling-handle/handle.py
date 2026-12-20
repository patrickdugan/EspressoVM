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


@dataclass(frozen=True)
class Ticket:
    request: Request
    script: str
    expires: int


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
        """)

    def install(self, handle, pin, epoch, scripts):
        """Trusted enrollment input standing in for an authenticated manifest."""
        scripts = tuple(scripts)
        if (not re.fullmatch(r"\$[a-z][a-z0-9]{2,20}", handle)
                or not re.fullmatch(r"[0-9a-f]{64}", pin)
                or type(epoch) is not int or epoch < 1 or not scripts
                or any(not re.fullmatch("0020[0-9a-f]{64}", s) for s in scripts)):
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
        if (type(now) is not int or now < 0 or type(r.sats) is not int
                or not 0 < r.sats <= 2100000000000000 or r.network != "regtest"
                or type(r.epoch) is not int or not re.fullmatch("[0-9a-f]{32}", r.invoice)):
            raise ValueError("invalid request")
        row = self.db.execute("SELECT pin,epoch FROM contacts WHERE handle=?", (r.handle,)).fetchone()
        if row != (r.pin, r.epoch):
            raise ValueError("unrecognized contact or stale epoch")

    def _existing(self, r, now):
        row = self.db.execute("""SELECT script,handle,epoch,sats,expires,used
            FROM slots WHERE invoice=?""", (r.invoice,)).fetchone()
        if row is None:
            return None
        if row[1:4] != (r.handle, r.epoch, r.sats) or row[5] or now >= row[4]:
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
                       (r.invoice, r.sats, now + 600, row[0]))
            return Ticket(r, row[0], now + 600)

    def admit(self, expected, ticket, proposed_script, proposed_sats, now):
        """Model a final host check before a separate wallet approval."""
        with self.db as db:
            db.execute("BEGIN IMMEDIATE")
            self._check(expected, now)
            original = self._existing(expected, now)
            if (not original or original != ticket or proposed_script != original.script
                    or type(proposed_sats) is not int or proposed_sats != expected.sats):
                raise ValueError("payment changed")
            db.execute("UPDATE slots SET used=1 WHERE invoice=?", (expected.invoice,))
