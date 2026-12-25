//! CWE-798 probe fixture (#1709 S3): credential comes from the environment, not a literal.

use std::env;

pub fn password() -> String {
    env::var("DB_PASSWORD").unwrap_or_default()
}
