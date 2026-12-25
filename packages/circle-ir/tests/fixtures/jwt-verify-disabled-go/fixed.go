// CWE-347 fixture: the same helpers as vulnerable.go with the signature
// checked and the algorithm pinned. Must produce no `jwt-verify-disabled`
// finding.
package auth

import (
	"errors"
	"fmt"

	"github.com/golang-jwt/jwt/v5"
)

var hmacKey = []byte("loaded-from-config")

type Claims struct {
	Role string `json:"role"`
	jwt.RegisteredClaims
}

func keyFor(t *jwt.Token) (interface{}, error) {
	return hmacKey, nil
}

func RoleFromToken(raw string) (string, error) {
	claims := &Claims{}
	parser := jwt.NewParser(jwt.WithValidMethods([]string{"HS256"}))
	if _, err := parser.ParseWithClaims(raw, claims, keyFor); err != nil {
		return "", err
	}
	return claims.Role, nil
}

func SubjectFromToken(raw string) (string, error) {
	tok, err := jwt.Parse(raw, func(t *jwt.Token) (interface{}, error) { return hmacKey, nil }, jwt.WithValidMethods([]string{"HS256"}))
	if err != nil {
		return "", err
	}
	return tok.Claims.(jwt.MapClaims)["sub"].(string), nil
}

func Verify(raw string) (*jwt.Token, error) {
	return jwt.Parse(raw, func(t *jwt.Token) (interface{}, error) {
		if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, fmt.Errorf("unexpected signing method %v", t.Header["alg"])
		}
		return hmacKey, nil
	})
}

func VerifyAllowNone(raw string) (*jwt.Token, error) {
	tok, err := jwt.NewParser(jwt.WithValidMethods([]string{"HS256"})).ParseWithClaims(raw, &Claims{}, func(t *jwt.Token) (interface{}, error) { return hmacKey, nil })
	if err != nil {
		return nil, errors.New("invalid token")
	}
	return tok, nil
}
