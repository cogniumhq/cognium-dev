// CWE-532 fixture: the same function as vulnerable.go with the secrets kept
// out of the logs. Must produce no `sensitive-data-in-log` finding.
package auth

import (
	"log"
	"log/slog"

	"github.com/sirupsen/logrus"
	"go.uber.org/zap"
)

type Config struct {
	APIKey       string
	ClientSecret string
	DBPassword   string
	PasswordMinLength int
}

func redact(s string) string {
	if len(s) <= 4 {
		return "****"
	}
	return "****" + s[len(s)-4:]
}

func Login(cfg Config, username, password string, sugar *zap.SugaredLogger, logger *zap.Logger) {
	log.Printf("login user=%s password_len=%d", username, len(password))
	log.Println("using api key", redact(cfg.APIKey))
	sugar.Infow("oauth exchange", "client_secret_set", cfg.ClientSecret != "")
	logger.Info("db connect", zap.Int("password_min_length", cfg.PasswordMinLength))
	logrus.WithFields(logrus.Fields{"user": username}).Info("login")
	slog.Debug("login", "user", username)
}
