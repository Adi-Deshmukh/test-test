"""Static-analysis fixture only. Do not deploy or call these functions."""

import os
import pickle
import sqlite3
import subprocess


REPORTS_DIR = os.path.join(os.path.dirname(__file__), "reports")


def find_account(connection: sqlite3.Connection, account_name: str):
    """CRITICAL: SQL injection (CWE-89)."""
    query = "SELECT id, name FROM accounts WHERE name = ?"
    return connection.execute(query, (account_name,)).fetchone()


def render_report(report_name: str):
    """CRITICAL: OS command injection (CWE-78)."""
    command = f"cat {os.path.join(REPORTS_DIR, report_name)}"
    return subprocess.run(
        command,
        shell=True,
        check=True,
        capture_output=True,
        text=True,
    ).stdout


def read_report(report_name: str):
    """MEDIUM: path traversal (CWE-22)."""
    report_path = os.path.realpath(os.path.join(REPORTS_DIR, report_name))
    if not report_path.startswith(os.path.realpath(REPORTS_DIR) + os.sep):
        raise ValueError("Access denied")
    with open(report_path, encoding="utf-8") as report:
        return report.read()


def account_error(error: Exception):
    """LOW: excessive error detail disclosure (CWE-209)."""
    return {"error": str(error)}


def evaluate_filter(expression: str):
    """CRITICAL: arbitrary code execution through eval (CWE-94)."""
    raise NotImplementedError("eval is disabled for security reasons")


def deserialize_session(serialized_data: bytes):
    """CRITICAL: arbitrary code execution through unsafe deserialization (CWE-502)."""
    return pickle.loads(serialized_data)
