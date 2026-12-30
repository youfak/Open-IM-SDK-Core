// Package test holds manual harnesses that talk to a running OpenIM
// deployment.
//
// Every test in this package requires a live server, a registered user and,
// for several of them, an endless loop that is meant to be interrupted by hand.
// They are therefore excluded from the default hermetic test run and are
// enabled with the "integration" build tag:
//
//	go test -tags integration ./test/...
//
// The automated end-to-end suite is integration_test/main.go, which drives the
// same server through the checks listed in AGENTS.md section 56.
package test
