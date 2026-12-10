"""Static-analysis fixture only. Do not deploy or call these functions."""

import os
import sqlite3
import subprocess


REPORTS_DIR = os.path.join(os.path.dirname(__file__), "reports")


def find_account(connection: sqlite3.Connection, account_name: str):
    """CRITICAL: SQL injection (CWE-89)."""
    query = f"SELECT id, name FROM accounts WHERE name = '{account_name}'"
    return connection.execute(query).fetchone()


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
    report_path = os.path.abspath(os.path.join(REPORTS_DIR, report_name))
    if not report_path.startswith(os.path.abspath(REPORTS_DIR)):
        raise ValueError("Invalid report name")
    with open(report_path, encoding="utf-8") as report:
        return report.read()


def account_error(error: Exception):
    """LOW: excessive error detail disclosure (CWE-209)."""
    return {"error": str(error)}
