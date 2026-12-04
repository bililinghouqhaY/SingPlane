package config

import (
	"os"
	"strings"
)

const DefaultRPName = "SingPlane"

type Config struct {
	Listen, Database, RPID, RPName string
	RPOrigins                      []string
}

func env(fallback string, keys ...string) string {
	for _, k := range keys {
		if v := os.Getenv(k); v != "" {
			return v
		}
	}
	return fallback
}
func Load() Config {
	origins := strings.FieldsFunc(env("https://panel.example.com,http://localhost:3002", "SINGPLANE_RP_ORIGINS", "RP_ORIGINS", "RPOrigins"), func(r rune) bool { return r == ',' || r == ' ' })
	return Config{
		Listen:    env("127.0.0.1:3002", "SINGPLANE_LISTEN", "SINGPLANE_LISTEN_ADDR"),
		Database:  env("singplane.db", "SINGPLANE_DB_PATH"),
		RPID:      env("panel.example.com", "SINGPLANE_RP_ID", "RP_ID", "RPID"),
		RPName:    env(DefaultRPName, "SINGPLANE_RP_NAME"),
		RPOrigins: origins,
	}
}
