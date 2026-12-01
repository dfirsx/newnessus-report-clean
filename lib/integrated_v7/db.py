"""Adapter SQLite agar engine v7 memakai database assessment New Nessus Report."""
import sqlite3
from .config import ROOT

DATABASE_PATH = ROOT / "data" / "app.db"

def connect():
    conn = sqlite3.connect(str(DATABASE_PATH), timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout=30000")
    return conn

def row_to_dict(row):
    return dict(row) if row is not None else {}

def rows_to_dicts(rows):
    return [dict(r) for r in rows]
