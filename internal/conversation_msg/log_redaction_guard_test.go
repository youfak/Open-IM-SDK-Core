package conversation_msg

import (
	"strings"
	"testing"

	"github.com/openimsdk/openim-sdk-core/v3/internal/logguard"
)

// TestNoLogCallCanCarryAMessageBody reads every source file of this package
// and refuses any log call that could write a message body, a stored record
// or a serialized conversation to a log.
//
// The scanner lives in internal/logguard so that the long connection, the
// event queue and this package are read by the same rules.
func TestNoLogCallCanCarryAMessageBody(t *testing.T) {
	violations, err := logguard.ViolationsOfDir(".")
	if err != nil {
		t.Fatalf("read the package: %v", err)
	}
	if len(violations) != 0 {
		t.Fatalf("%d log calls can carry a message body:\n%s", len(violations), strings.Join(violations, "\n"))
	}
}
