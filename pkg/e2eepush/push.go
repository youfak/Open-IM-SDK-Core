// Package e2eepush keeps the push information of a message that carries an
// encrypted envelope free of the text an application wrote.
//
// An application hands the SDK the text a push notification carries: a title,
// a preview of the body and extension strings. The server turns that text into
// the notification it sends through APNs, FCM, JPush and Getui, hands it to
// the webhook of an operator and stores it next to the message. A message
// that carries an encrypted envelope must therefore not carry it.
//
// What stays is what carries no message content: the sound of an iOS push and
// whether it counts a badge.
//
// # Known limit
//
// An application that writes message content into a field this package keeps,
// such as the name of a sound, is not detectable here. The same holds for the
// fields of the wire message the server needs in order to route it, such as
// the content type and the message id.
//
// HasText reads the four fields it knows and nothing else. A field a newer
// build added is reported by HasUnknownFields instead: Sanitized drops it,
// and a payload that still carries one is refused at the last hop.
package e2eepush

import "github.com/openimsdk/protocol/sdkws"

// Sanitized returns the push information a message that carries an encrypted
// envelope may keep: the same options without the text an application wrote.
//
// It returns a new value and leaves info untouched, so that an application
// keeps the push information it handed over. A nil info stays nil: a message
// that carried none must not gain one.
//
// Fields this build does not know are dropped: they may carry text.
func Sanitized(info *sdkws.OfflinePushInfo) *sdkws.OfflinePushInfo {
	if info == nil {
		return nil
	}
	return &sdkws.OfflinePushInfo{
		IOSPushSound:  info.IOSPushSound,
		IOSBadgeCount: info.IOSBadgeCount,
	}
}

// HasText reports whether info carries text an application wrote.
func HasText(info *sdkws.OfflinePushInfo) bool {
	if info == nil {
		return false
	}
	return info.Title != "" || info.Desc != "" || info.Ex != "" || info.SignalInfo != ""
}

// HasUnknownFields reports whether info carries a field this build does not
// know.
//
// Protobuf keeps such a field and writes it back out, so it can carry the body
// of a message past every check that only knows the fields of this build.
// Sanitized drops it; a payload that still carries one must not be sent.
func HasUnknownFields(info *sdkws.OfflinePushInfo) bool {
	if info == nil {
		return false
	}
	return len(info.ProtoReflect().GetUnknown()) != 0
}
