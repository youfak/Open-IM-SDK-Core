package open_im_sdk

import (
	"context"

	"github.com/openimsdk/openim-sdk-core/v3/pkg/ccontext"
	"github.com/openimsdk/openim-sdk-core/v3/pkg/sdkerrs"
)

// EnsureMLSKeyPackages brings the one-time MLS KeyPackage inventory of this
// device up to target and returns the inventory the directory reports.
//
// A peer consumes one KeyPackage every time it adds this device to a group,
// and the directory refuses an add when the stock of the target device is
// exhausted. Nothing here ever falls back to another protocol or to
// plaintext: a device whose stock cannot be brought up simply cannot be added
// to a new group until it can.
func EnsureMLSKeyPackages(operationID string, target int) (int, error) {
	if IMUserContext == nil {
		return 0, sdkerrs.ErrSDKNotInit.WrapMsg("EnsureMLSKeyPackages")
	}
	if operationID == "" {
		return 0, sdkerrs.ErrArgs.WrapMsg("EnsureMLSKeyPackages operationID is empty")
	}
	return IMUserContext.EnsureMLSKeyPackages(
		ccontext.WithOperationID(context.Background(), operationID), target)
}

// EnsureMLSKeyPackages brings the one-time MLS KeyPackage inventory of this
// device up to target.
//
// Every gate refuses before anything is uploaded: an unreasonable target, a
// session without an installed group engine and a session whose device
// request context cannot be built all leave the inventory untouched.
func (u *UserContext) EnsureMLSKeyPackages(ctx context.Context, target int) (int, error) {
	if target <= 0 {
		return 0, sdkerrs.ErrArgs.WrapMsg("EnsureMLSKeyPackages target must be positive")
	}
	engine := u.mlsEngineOrNil()
	if engine == nil {
		return 0, errNoMLSEngine
	}
	reqCtx, err := u.deviceRequestContext(ctx, "EnsureMLSKeyPackages")
	if err != nil {
		return 0, err
	}
	return engine.EnsureKeyPackages(reqCtx, target)
}
