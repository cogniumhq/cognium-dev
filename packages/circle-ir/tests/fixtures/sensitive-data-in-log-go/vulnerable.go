// CWE-532 fixture: secrets written to logs. Each line marked FLAG must produce
// exactly one `sensitive-data-in-log` finding.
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
}

func Login(cfg Config, username, password string, sugar *zap.SugaredLogger, logger *zap.Logger) {
	log.Printf("login user=%s password=%s", username, password) // FLAG
	log.Println("using api key", cfg.APIKey) // FLAG
	sugar.Infow("oauth exchange", "client_secret", cfg.ClientSecret) // FLAG
	logger.Info("db connect", zap.String("password", cfg.DBPassword)) // FLAG
	logrus.WithFields(logrus.Fields{"user": username, "password": password}).Info("login") // FLAG
	slog.Debug("login", "user", username, "secret", cfg.ClientSecret) // FLAG
}
