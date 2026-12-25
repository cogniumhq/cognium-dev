//! CWE-798 probe fixture (#1709 S3): a constant holds a literal password.

// FLAG
pub const DB_PASSWORD: &str = "Pr0d-DB-pass!2024";

pub fn password() -> &'static str {
    DB_PASSWORD
}
