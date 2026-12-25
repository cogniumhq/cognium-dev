"""CWE-798 probe fixture (#1709 S2): named module constant holds a literal password."""

# FLAG
DB_PASSWORD = "Pr0d-DB-pass!2024"


def password() -> str:
    return DB_PASSWORD