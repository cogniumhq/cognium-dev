"""CWE-798 probe fixture (#1709 S2): credential from the environment, not a literal."""

import os

DB_PASSWORD = os.environ.get("DB_PASSWORD", "")


def password() -> str:
    return DB_PASSWORD