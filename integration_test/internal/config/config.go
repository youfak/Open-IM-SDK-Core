package config

import (
	"os"

	"github.com/openimsdk/openim-sdk-core/v3/sdk_struct"
	"github.com/openimsdk/protocol/constant"
)

// envOr returns the environment value for key, or fallback when it is unset.
func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

const (
	PlatformID          = constant.AndroidPlatformID
	LogLevel            = 3
	DataDir             = "./data/"
	LogFilePath         = "./logs/"
	IsLogStandardOutput = false
)

// Configuration of the end-to-end suite.
//
// The defaults match the upstream CI stack, whose administrator shared secret
// is "123456". A local deployment normally uses a different secret, so every
// value can be overridden through the environment:
//
//	OPENIM_TEST_IP          API and WebSocket host (default 127.0.0.1)
//	OPENIM_TEST_API_PORT    API port (default 10002)
//	OPENIM_TEST_WS_PORT     WebSocket port (default 10001)
//	OPENIM_TEST_ADMIN_USER  administrator user ID (default imAdmin)
//	OPENIM_TEST_SECRET      administrator shared secret (default 123456)
var (
	TestIP      = envOr("OPENIM_TEST_IP", "127.0.0.1")
	APIAddr     = "http://" + TestIP + ":" + envOr("OPENIM_TEST_API_PORT", "10002")
	WsAddr      = "ws://" + TestIP + ":" + envOr("OPENIM_TEST_WS_PORT", "10001")
	AdminUserID = envOr("OPENIM_TEST_ADMIN_USER", "imAdmin")
	Secret      = envOr("OPENIM_TEST_SECRET", "123456")
)

func GetConf() sdk_struct.IMConfig {
	var cf sdk_struct.IMConfig
	cf.ApiAddr = APIAddr
	cf.WsAddr = WsAddr
	cf.DataDir = DataDir
	cf.LogLevel = LogLevel
	cf.PlatformID = int32(PlatformID)
	cf.LogFilePath = LogFilePath
	cf.IsLogStandardOutput = IsLogStandardOutput
	return cf
}
