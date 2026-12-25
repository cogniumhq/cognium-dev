// CWE-798 probe fixture (#1709 S3): credential comes from the environment, not a literal.
package cred

import "os"

func Password() string {
	return os.Getenv("DB_PASSWORD")
}
