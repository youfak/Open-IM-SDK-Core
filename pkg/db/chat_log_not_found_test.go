//go:build !js

package db

import (
	"context"
	"errors"
	"testing"

	"github.com/openimsdk/tools/errs"
	"gorm.io/gorm"
)

// The conversation layer tells "this device does not hold that message" from a
// database that cannot answer: a destruction that names a message this device
// never received destroys nothing here, while a failure of the database must
// stop the notifications of the conversation.
func TestGetMessageBySeqReportsAMessageThatIsNotThere(t *testing.T) {
	ctx := context.Background()
	db, err := NewDataBase(ctx, "db-not-found-user", t.TempDir(), 6)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := db.Close(ctx); err != nil {
			t.Error(err)
		}
	}()

	_, err = db.GetMessageBySeq(ctx, "si_alice_bob", 42)
	if err == nil {
		t.Fatal("a message that is not there must be reported")
	}
	t.Logf("err = %v", err)
	byErrs := errs.ErrRecordNotFound.Is(err)
	byUnwrap := errors.Is(errs.Unwrap(err), errs.ErrRecordNotFound)
	byGorm := errors.Is(err, gorm.ErrRecordNotFound)
	t.Logf("errs.Is=%v unwrap=%v gorm.Is=%v", byErrs, byUnwrap, byGorm)
	if !byErrs && !byUnwrap && !byGorm {
		t.Fatalf("a message that is not there cannot be told from a failure of the database: %v", err)
	}
}
