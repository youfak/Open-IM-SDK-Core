package msgtest

import (
	"fmt"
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

// Configuration of the live-server message simulation harness.
//
// Every value can be overridden through the environment so the harness can be
// pointed at a local OpenIM stack without editing the source. A local stack
// usually uses "imAdmin" as its administrator instead of the upstream default
// "openIMAdmin":
//
//	OPENIM_TEST_IP          host of the OpenIM endpoints (default 127.0.0.1)
//	OPENIM_TEST_API_PORT    API port (default 10002)
//	OPENIM_TEST_WS_PORT     WebSocket port (default 10001)
//	OPENIM_TEST_SECRET      administrator secret (default openIM123)
//	OPENIM_TEST_ADMIN_USER  administrator user ID (default openIMAdmin)
var (
	TESTIP        = envOr("OPENIM_TEST_IP", "127.0.0.1")
	API_PORT      = envOr("OPENIM_TEST_API_PORT", "10002")
	WS_PORT       = envOr("OPENIM_TEST_WS_PORT", "10001")
	APIADDR       = fmt.Sprintf("http://%v:%v", TESTIP, API_PORT)
	WSADDR        = fmt.Sprintf("ws://%v:%v", TESTIP, WS_PORT)
	SECRET        = envOr("OPENIM_TEST_SECRET", "openIM123")
	MANAGERUSERID = envOr("OPENIM_TEST_ADMIN_USER", "openIMAdmin")

	PLATFORMID = constant.WindowsPlatformID
	LogLevel   = uint32(5)
)

func GetConfig() *sdk_struct.IMConfig {
	var cf sdk_struct.IMConfig
	cf.ApiAddr = APIADDR
	cf.PlatformID = int32(PLATFORMID)
	cf.WsAddr = WSADDR
	cf.DataDir = "./"
	cf.LogLevel = LogLevel
	cf.IsLogStandardOutput = true
	cf.LogFilePath = ""
	return &cf
}
