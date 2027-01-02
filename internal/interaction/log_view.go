package interaction

import (
	"github.com/openimsdk/openim-sdk-core/v3/pkg/logview"
	"github.com/openimsdk/protocol/sdkws"
)

// Log views of the long connection.
//
// A websocket frame carries the whole request or the whole response, messages
// included, and a request carries the credential of this device. None of them
// may reach a log, so every value this package logs about a frame goes through
// a view that keeps the identifiers and the size and drops the payload.

// wsReqLogView is what a log may carry about a websocket request.
type wsReqLogView struct {
	ReqIdentifier int
	SendID        string
	OperationID   string
	MsgIncr       string
	DataLength    int
}

// logWsReq returns the view of a websocket request.
func logWsReq(r GeneralWsReq) any {
	return wsReqLogView{
		ReqIdentifier: r.ReqIdentifier,
		SendID:        r.SendID,
		OperationID:   r.OperationID,
		MsgIncr:       r.MsgIncr,
		DataLength:    len(r.Data),
	}
}

// logWsReqPtr returns the view of a websocket request.
func logWsReqPtr(r *GeneralWsReq) any {
	if r == nil {
		return nil
	}
	return logWsReq(*r)
}

// wsRespLogView is what a log may carry about a websocket response.
type wsRespLogView struct {
	ReqIdentifier int
	ErrCode       int
	ErrMsg        string
	MsgIncr       string
	OperationID   string
	DataLength    int
}

// logWsResp returns the view of a websocket response.
func logWsResp(r GeneralWsResp) any {
	return wsRespLogView{
		ReqIdentifier: r.ReqIdentifier,
		ErrCode:       r.ErrCode,
		ErrMsg:        r.ErrMsg,
		MsgIncr:       r.MsgIncr,
		OperationID:   r.OperationID,
		DataLength:    len(r.Data),
	}
}

// logWsRespPtr returns the view of a websocket response.
func logWsRespPtr(r *GeneralWsResp) any {
	if r == nil {
		return nil
	}
	return logWsResp(*r)
}

// subUserOnlineStatusLogView is what a log may carry about an online status
// notification.
type subUserOnlineStatusLogView struct {
	SubscriberCount int
}

// logSubUserOnlineStatusTips returns the view of an online status
// notification.
func logSubUserOnlineStatusTips(t *sdkws.SubUserOnlineStatusTips) any {
	if t == nil {
		return nil
	}
	return subUserOnlineStatusLogView{SubscriberCount: len(t.Subscribers)}
}

// logValue returns what a log may carry about v.
//
// The frames of this package have views here; every other value is rendered
// by the shared views of pkg/logview.
func logValue(v any) any {
	switch t := v.(type) {
	case nil:
		return nil
	case GeneralWsReq:
		return logWsReq(t)
	case *GeneralWsReq:
		return logWsReqPtr(t)
	case GeneralWsResp:
		return logWsResp(t)
	case *GeneralWsResp:
		return logWsRespPtr(t)
	case *sdkws.SubUserOnlineStatusTips:
		return logSubUserOnlineStatusTips(t)
	default:
		return logview.Value(v)
	}
}
