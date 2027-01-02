package common

import (
	"strings"
	"testing"

	"github.com/openimsdk/openim-sdk-core/v3/internal/logguard"
)

// TestNoLogCallOfTheEventQueueCanCarryAMessageBody reads every source file of
// this package and refuses any log call that could write a message body to a
// log. The queue carries the whole push batch of the long connection, so a
// value logged here without a view is a body in the log file.
func TestNoLogCallOfTheEventQueueCanCarryAMessageBody(t *testing.T) {
	violations, err := logguard.ViolationsOfDir(".")
	if err != nil {
		t.Fatalf("read the package: %v", err)
	}
	if len(violations) != 0 {
		t.Fatalf("%d log calls can carry a message body:\n%s", len(violations), strings.Join(violations, "\n"))
	}
}
