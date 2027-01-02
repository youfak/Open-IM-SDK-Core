package conversation_msg

import (
	"errors"
	"fmt"
)

// A rewrite of a message by the server and end-to-end encryption.
//
// A message that travelled encrypted was opened by this device and is stored
// as this device opened it. The server holds no key: it cannot read such a
// message and it cannot produce one. A notification that asks this device to
// replace the body of a stored message therefore carries nothing this device
// can verify, and applying it would let whoever controls the server put text
// of its own into an encrypted conversation: in the history, in the preview
// of the conversation and in the results of a search.
//
// # Rules
//
//   - While end-to-end encryption is active a notification that rewrites the
//     body of a message is refused before its body is read.
//   - A session without encryption keeps applying those notifications exactly
//     as before.
//
// # Known limit of this slice
//
//   - The features that produce these notifications, the modification of a
//     message and a streaming message, are unavailable in an encrypted
//     conversation. Restoring them needs a way for the sender to sign what it
//     asks for, which is a change of the protocol and is not decided here.
var (
	// ErrE2EEServerRewriteRefused means a rewrite of a message by the server
	// was not applied because end-to-end encryption is active.
	ErrE2EEServerRewriteRefused = errors.New("conversation_msg: a rewrite of a message by the server is not applied while end-to-end encryption is active")
)

// refuseServerRewriteWhenEncrypted reports whether a notification that
// rewrites the body of a stored message may be applied.
//
// It returns nil only when end-to-end encryption is not active. The check
// happens before the notification is parsed, so a refused notification leaves
// no body behind in a log and reaches no store.
func (c *Conversation) refuseServerRewriteWhenEncrypted() error {
	if !c.E2EEPolicy().active() {
		return nil
	}
	return fmt.Errorf("%w: the server holds no key and cannot rewrite a message", ErrE2EEServerRewriteRefused)
}
