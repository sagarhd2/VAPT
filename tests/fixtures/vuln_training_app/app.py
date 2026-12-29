"""Isolated local training fixture for Phase 4 AST static analysis testing."""

import hashlib
import os
import sqlite3
import yaml


def unsafe_lookup(conn: sqlite3.Connection, user_id: str):
    cur = conn.cursor()
    cur.execute(f"SELECT id, name FROM items WHERE id = '{user_id}'")
    return cur.fetchone()


def safe_lookup(conn: sqlite3.Connection, user_id: str):
    cur = conn.cursor()
    cur.execute("SELECT id, name FROM items WHERE id = ?", (user_id,))
    return cur.fetchone()


def unsafe_yaml_parse(raw_yaml: str):
    return yaml.load(raw_yaml, Loader=yaml.FullLoader)


def safe_yaml_parse(raw_yaml: str):
    return yaml.safe_load(raw_yaml)


def unsafe_read_report(base_dir: str, filename: str):
    target = os.path.join(base_dir, filename)
    fh = open(target, "r", encoding="utf-8")
    return fh.read()


def safe_read_report(base_dir: str, filename: str):
    base_abs = os.path.abspath(base_dir)
    target = os.path.abspath(os.path.join(base_abs, filename))
    if os.path.commonpath([base_abs, target]) != base_abs:
        raise ValueError("Path escapes base_dir")
    with open(target, "r", encoding="utf-8") as fh:
        return fh.read()


def weak_password_hash(password: str) -> str:
    return hashlib.md5(password.encode("utf-8")).hexdigest()


def silent_error_swallow():
    try:
        return int("not_a_number")
    except Exception:
        pass
