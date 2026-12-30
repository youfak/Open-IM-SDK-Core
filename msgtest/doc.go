// Package msgtest holds live-server message simulation harnesses.
//
// The tests require a running OpenIM deployment and registered users, so they
// are excluded from the default hermetic test run and are enabled with the
// "integration" build tag:
//
//	go test -tags integration ./msgtest/...
//
// The administrator account, the API and WebSocket addresses and the shared
// secret are taken from the environment; see config.go.
package msgtest
