package com.cognium.probe.cred;

/**
 * CWE-798 probe fixture (#1709 S1): credential comes from the environment, not a literal.
 */
public class Fixed {
  private static final String DB_PASSWORD = System.getenv("DB_PASSWORD");

  public static String password() {
    return DB_PASSWORD;
  }
}