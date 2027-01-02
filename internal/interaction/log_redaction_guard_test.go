package interaction

import (
	"strings"
	"testing"

	"github.com/openimsdk/openim-sdk-core/v3/internal/logguard"
)

// TestNoLogCallOfTheLongConnectionCanCarryAMessageBody reads every source
// file of this package and refuses any log call that could write a message
// body, a whole websocket frame or a credential to a log.
func TestNoLogCallOfTheLongConnectionCanCarryAMessageBody(t *testing.T) {
	violations, err := logguard.ViolationsOfDir(".")
	if err != nil {
		t.Fatalf("read the package: %v", err)
	}
	if len(violations) != 0 {
		t.Fatalf("%d log calls can carry a message body:\n%s", len(violations), strings.Join(violations, "\n"))
	}
}
