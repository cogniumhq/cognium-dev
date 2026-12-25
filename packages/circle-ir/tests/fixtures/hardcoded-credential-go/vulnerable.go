// CWE-798 probe fixture (#1709 S3): a package constant holds a literal password.
package cred

// FLAG
const DBPassword = "Pr0d-DB-pass!2024"

func Password() string {
	return DBPassword
}
