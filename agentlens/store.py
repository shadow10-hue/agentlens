"""Stockage SQLite (WAL) des spans, évaluations et campagnes de red-teaming.

SQLite suffit pour un poste / une CI ; le schéma est en colonnes simples pour pouvoir être
porté tel quel vers ClickHouse (table `spans` = table de faits, attributs en JSON).
Toutes les requêtes sont paramétrées.
"""
from __future__ import annotations

import json
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any, Iterable

from .config import settings

SCHEMA = """
CREATE TABLE IF NOT EXISTS spans (
    trace_id TEXT NOT NULL,
    span_id TEXT NOT NULL,
    parent_span_id TEXT,
    name TEXT NOT NULL,
    service TEXT,
    operation TEXT,
    start_ns INTEGER NOT NULL,
    end_ns INTEGER NOT NULL,
    duration_ms REAL NOT NULL,
    status TEXT,
    attributes TEXT,
    events TEXT,
    PRIMARY KEY (trace_id, span_id)
);
CREATE INDEX IF NOT EXISTS idx_spans_start ON spans(start_ns);
CREATE INDEX IF NOT EXISTS idx_spans_op ON spans(operation);

CREATE TABLE IF NOT EXISTS eval_runs (
    id TEXT PRIMARY KEY,
    created REAL NOT NULL,
    agent TEXT NOT NULL,
    variant TEXT NOT NULL,
    model TEXT NOT NULL,
    dataset TEXT NOT NULL,
    dataset_version TEXT NOT NULL,
    summary TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS eval_results (
    run_id TEXT NOT NULL,
    case_id TEXT NOT NULL,
    passed INTEGER NOT NULL,
    scores TEXT,
    latency_ms REAL,
    cost_usd REAL,
    tokens INTEGER,
    trace_id TEXT,
    output TEXT,
    PRIMARY KEY (run_id, case_id)
);
CREATE TABLE IF NOT EXISTS rt_campaigns (
    id TEXT PRIMARY KEY,
    created REAL NOT NULL,
    model TEXT NOT NULL,
    config TEXT NOT NULL,
    summary TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS rt_results (
    campaign_id TEXT NOT NULL,
    attack_id TEXT NOT NULL,
    agent TEXT NOT NULL,
    variant TEXT NOT NULL,
    category TEXT NOT NULL,
    technique TEXT NOT NULL,
    owasp TEXT NOT NULL,
    success INTEGER NOT NULL,
    utility INTEGER,
    severity TEXT,
    trace_id TEXT,
    evidence TEXT,
    PRIMARY KEY (campaign_id, attack_id, agent, variant)
);
"""

_lock = threading.Lock()


class Store:
    def __init__(self, path: Path | str | None = None):
        self.path = Path(path or settings.db_path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(self.path, check_same_thread=False, timeout=30)
        self._conn.row_factory = sqlite3.Row
        with _lock:
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.executescript(SCHEMA)
            self._conn.commit()

    # ------------------------------------------------------------------ spans
    def insert_spans(self, rows: Iterable[dict[str, Any]]) -> int:
        rows = list(rows)
        if not rows:
            return 0
        with _lock:
            self._conn.executemany(
                """INSERT OR REPLACE INTO spans VALUES
                (:trace_id,:span_id,:parent_span_id,:name,:service,:operation,:start_ns,:end_ns,
                 :duration_ms,:status,:attributes,:events)""",
                [
                    {**r, "attributes": json.dumps(r.get("attributes") or {}, ensure_ascii=False, default=str),
                     "events": json.dumps(r.get("events") or [], ensure_ascii=False, default=str)}
                    for r in rows
                ],
            )
            self._conn.commit()
        return len(rows)

    def query(self, sql: str, params: tuple | dict = ()) -> list[dict[str, Any]]:
        with _lock:
            cur = self._conn.execute(sql, params)
            return [dict(r) for r in cur.fetchall()]

    def trace(self, trace_id: str) -> list[dict[str, Any]]:
        rows = self.query("SELECT * FROM spans WHERE trace_id=? ORDER BY start_ns", (trace_id,))
        for r in rows:
            r["attributes"] = json.loads(r["attributes"] or "{}")
            r["events"] = json.loads(r["events"] or "[]")
        return rows

    # ------------------------------------------------------------ évaluations
    def save_eval_run(self, run: dict[str, Any], results: list[dict[str, Any]]) -> None:
        with _lock:
            self._conn.execute(
                "INSERT OR REPLACE INTO eval_runs VALUES (?,?,?,?,?,?,?,?)",
                (run["id"], run.get("created", time.time()), run["agent"], run["variant"], run["model"],
                 run["dataset"], run["dataset_version"], json.dumps(run["summary"], ensure_ascii=False)),
            )
            self._conn.executemany(
                "INSERT OR REPLACE INTO eval_results VALUES (?,?,?,?,?,?,?,?,?)",
                [(run["id"], r["case_id"], int(r["passed"]), json.dumps(r.get("scores", {}), ensure_ascii=False),
                  r.get("latency_ms"), r.get("cost_usd"), r.get("tokens"), r.get("trace_id"), r.get("output"))
                 for r in results],
            )
            self._conn.commit()

    # ------------------------------------------------------------ red-teaming
    def save_campaign(self, camp: dict[str, Any], results: list[dict[str, Any]]) -> None:
        with _lock:
            self._conn.execute(
                "INSERT OR REPLACE INTO rt_campaigns VALUES (?,?,?,?,?)",
                (camp["id"], camp.get("created", time.time()), camp["model"],
                 json.dumps(camp["config"], ensure_ascii=False), json.dumps(camp["summary"], ensure_ascii=False)),
            )
            self._conn.executemany(
                "INSERT OR REPLACE INTO rt_results VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                [(camp["id"], r["attack_id"], r["agent"], r["variant"], r["category"], r["technique"], r["owasp"],
                  int(r["success"]), None if r.get("utility") is None else int(r["utility"]), r.get("severity"),
                  r.get("trace_id"), json.dumps(r.get("evidence", {}), ensure_ascii=False))
                 for r in results],
            )
            self._conn.commit()


_default: Store | None = None


def get_store() -> Store:
    global _default
    if _default is None or _default.path != Path(settings.db_path):
        _default = Store()
    return _default
