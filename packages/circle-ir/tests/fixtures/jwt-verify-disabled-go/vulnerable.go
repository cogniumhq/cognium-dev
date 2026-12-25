// CWE-347 fixture: JWT signature verification skipped. Each line marked FLAG
// must produce exactly one `jwt-verify-disabled` finding.
package auth

import (
	"errors"

	"github.com/golang-jwt/jwt/v5"
)

var hmacKey = []byte("loaded-from-config")

type Claims struct {
	Role string `json:"role"`
	jwt.RegisteredClaims
}

func RoleFromToken(raw string) (string, error) {
	claims := &Claims{}
	parser := jwt.NewParser()
	if _, _, err := parser.ParseUnverified(raw, claims); err != nil { // FLAG
		return "", err
	}
	return claims.Role, nil
}

func SubjectFromToken(raw string) (string, error) {
	tok, _, err := jwt.NewParser().ParseUnverified(raw, jwt.MapClaims{}) // FLAG
	if err != nil {
		return "", err
	}
	return tok.Claims.(jwt.MapClaims)["sub"].(string), nil
}

func Verify(raw string) (*jwt.Token, error) {
	return jwt.Parse(raw, func(t *jwt.Token) (interface{}, error) { return hmacKey, nil }) // FLAG
}

func VerifyAllowNone(raw string) (*jwt.Token, error) {
	tok, err := jwt.ParseWithClaims(raw, &Claims{}, func(t *jwt.Token) (interface{}, error) { return jwt.UnsafeAllowNoneSignatureType, nil }) // FLAG
	if err != nil {
		return nil, errors.New("invalid token")
	}
	return tok, nil
}
