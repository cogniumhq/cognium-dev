package com.cognium.probe.cred;

/**
 * CWE-798 probe fixture (#1709 S1): a named constant holds a literal password.
 * Lines marked FLAG must emit exactly one {@code hardcoded-credential} finding.
 */
public class Vulnerable {
  // FLAG
  private static final String DB_PASSWORD = "Pr0d-DB-pass!2024";

  public static String password() {
    return DB_PASSWORD;
  }
}