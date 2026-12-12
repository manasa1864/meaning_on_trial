"""Tamper-evident audit log: every decision, delivered or escalated.

Each entry carries the hash of the previous one, so any edit or deletion in the
middle breaks verification. Only redacted content and ciphertext references are
stored; never raw sensitive values.

`AuditLog` lives in memory (experiments, tests). `FileAuditLog` is what the live
server uses: a record is on the disk before the action it describes takes
effect, so if the record cannot be written, the action does not happen.

Limits: the chain shows that records were changed, not who changed them. Someone
who controls the whole machine could rewrite the file from start to end, or cut
records off its end while the server is stopped.
"""
from __future__ import annotations

import json
import os
import time

from .util import canonical_json, sha256


class LogError(RuntimeError):
    """The log cannot be trusted or cannot be written."""


def _hash(e: dict) -> str:
    return sha256(canonical_json({k: e[k] for k in ("seq", "prev", "time", "record")}))


def chain_ok(entries: list[dict]) -> bool:
    prev = "genesis"
    for i, e in enumerate(entries):
        try:
            if e["seq"] != i or e["prev"] != prev or _hash(e) != e["hash"]:
                return False
        except (KeyError, TypeError):
            return False
        prev = e["hash"]
    return True


class AuditLog:
    def __init__(self):
        self.entries: list[dict] = []

    def append(self, record: dict) -> str:
        e = {"seq": len(self.entries), "prev": self.entries[-1]["hash"] if self.entries else "genesis",
             "time": round(time.time(), 3), "record": record}
        e["hash"] = _hash(e)
        self._store(e)
        self.entries.append(e)
        return e["hash"]

    def _store(self, entry: dict):
        pass

    def verify(self) -> bool:
        return chain_ok(self.entries)

    def dump(self, path: str):
        with open(path, "w", encoding="utf-8") as f:
            for e in self.entries:
                f.write(json.dumps(e) + "\n")


class FileAuditLog(AuditLog):
    """Append-only file. One process at a time; verified when opened."""

    def __init__(self, path: str):
        super().__init__()
        self.path = path
        os.makedirs(os.path.dirname(path), exist_ok=True)
        self._lock_file = self._take_lock(path + ".lock")
        try:
            self._file = open(path, "a+b")
            self.entries, self._end, torn = self._read()
            if torn:                    # power loss mid-write: that record was never acknowledged
                self._file.truncate(self._end)
                self.append({"kind": "access", "event": "unfinished_record_removed", "bytes": torn})
        except BaseException:
            self.close()
            raise

    @staticmethod
    def _take_lock(path: str):
        f = open(path, "a+b")
        try:
            if os.name == "nt":
                import msvcrt
                f.seek(0)
                msvcrt.locking(f.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            f.close()
            raise LogError("Another server is already using this audit log. Close it first.") from None
        return f                        # held until the process ends

    def _read(self):
        """(entries, end of the last complete record, bytes after it). Raises if the chain is broken."""
        self._file.seek(0)
        data = self._file.read()
        end = data.rfind(b"\n") + 1
        try:
            entries = [json.loads(line) for line in data[:end].splitlines()]
        except ValueError:
            entries = None
        if entries is None or not chain_ok(entries):
            raise LogError(f"The audit log {self.path} was changed or damaged: its hash chain does not add up. "
                           "Nothing was started. Keep the file as evidence; to begin a new log, move it elsewhere.")
        return entries, end, len(data) - end

    def _store(self, entry: dict):
        line = canonical_json(entry).encode() + b"\n"
        try:
            self._file.truncate(self._end)           # drop the remains of an earlier failed write
            self._file.write(line)
            self._file.flush()
            os.fsync(self._file.fileno())
        except (OSError, ValueError) as e:
            raise LogError(f"The audit log cannot be written ({e}).") from None
        self._end += len(line)

    def verify(self) -> bool:
        """Checks what is on the disk now, and that it is what this process wrote."""
        try:
            entries, _, _ = self._read()
        except (LogError, OSError):
            return False
        return len(entries) == len(self.entries) and (
            not entries or entries[-1]["hash"] == self.entries[-1]["hash"])

    def close(self):
        for f in (getattr(self, "_file", None), self._lock_file):
            if f is not None:
                try:
                    f.close()
                except OSError:
                    pass
