package conversation_msg

import (
	"errors"
	"fmt"
)

// Input states and end-to-end encryption.
//
// An input state is not chat: it says that an account is typing. It is
// nevertheless a message this device sends to the server and a message it
// accepts from it, so it is held to the same rule as every other message that
// leaves or enters this process.
//
// # Rules
//
//   - While end-to-end encryption is active an input state is not sent. It
//     would leave this process in plaintext, and the outbound boundary covers
//     every path that reaches the server, not only the paths that carry chat.
//   - While end-to-end encryption is active an input state that arrives is
//     not accepted. It carries no envelope, so nothing authenticates the
//     account it names, and an unauthenticated signal must never drive the
//     state this device reports to the application.
//   - A session without encryption keeps its input states exactly as before.
//
// # Known limit of this slice
//
//   - An input state cannot be encrypted today: the envelope of the protocol
//     carries chat messages and MLS control messages only. Restoring the
//     feature in an encrypted conversation needs a control kind of its own,
//     which is a change of the protocol and is not decided here.
var (
	// ErrE2EETypingRefused means an input state was not sent because
	// end-to-end encryption is active.
	ErrE2EETypingRefused = errors.New("conversation_msg: an input state is not sent while end-to-end encryption is active")
)

// refuseInputStateWhenEncrypted reports whether an input state may leave this
// process.
//
// It returns nil only when end-to-end encryption is not active. The check
// happens before any part of the message is built, so a refused input state
// leaves no plaintext behind and reaches no connection.
func (c *Conversation) refuseInputStateWhenEncrypted() error {
	if !c.E2EEPolicy().active() {
		return nil
	}
	return fmt.Errorf("%w: it would leave this process in plaintext", ErrE2EETypingRefused)
}
