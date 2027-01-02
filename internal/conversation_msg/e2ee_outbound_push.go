package conversation_msg

import (
	"errors"
	"fmt"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/e2eepush"
	"github.com/openimsdk/protocol/sdkws"
)

// The push text of an outgoing message.
//
// Binding an envelope removes the text an application wrote for a push
// notification. The last hop before the wire refuses a message that carries an
// envelope and still carries that text, so that no later change of the order
// of the two can put it back on the wire.

// ErrE2EEPushTextRefused means a message that carries an encrypted envelope
// still carried push text or a push field this build does not know when it
// reached the transport. It is not sent.
var ErrE2EEPushTextRefused = errors.New("conversation_msg: an encrypted message carries push text")

// refusePushTextWhenSealed refuses a message that carries an envelope and the
// text an application wrote for a push notification.
func refusePushTextWhenSealed(ws *sdkws.MsgData) error {
	if ws == nil || ws.GetE2EeEnvelope() == nil {
		return nil
	}
	if e2eepush.HasText(ws.OfflinePushInfo) {
		return fmt.Errorf("%w: message %q", ErrE2EEPushTextRefused, ws.ClientMsgID)
	}
	if e2eepush.HasUnknownFields(ws.OfflinePushInfo) {
		return fmt.Errorf("%w: message %q carries a push field this build does not know",
			ErrE2EEPushTextRefused, ws.ClientMsgID)
	}
	return nil
}
