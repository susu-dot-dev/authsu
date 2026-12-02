package store_test

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/store"
)

func TestPictureStore(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s := newFake(outcome{results: []store.Result{{Changes: 1}}}, batchOf(2, map[int][][]any{1: {row(int64(1))}}),
		returning(row([]byte("image")))).store()
	wrote, err := s.SavePicture(ctx, "user", "session", time.Unix(99, 0), "picture", "url", input.Picture{})
	if !wrote || err != nil {
		t.Fatalf("save = %v, %v", wrote, err)
	}
	live, err := s.ClearPicture(ctx, "user", "session", time.Unix(99, 0))
	if !live || err != nil {
		t.Fatal(err)
	}
	file, err := s.ReadPicture(ctx, mustUserID(t, orgTestID))
	if string(file) != "image" || err != nil {
		t.Fatalf("file = %q, %v", file, err)
	}
}

// A revoked session cannot overwrite or clear an existing picture. Account revocation
// also makes the public link stop resolving.
func TestPictureRevocationOnMigratedAccount(t *testing.T) {
	t.Parallel()
	d := openDB(t, "0007_audit_events.sql")
	d.seedWorld()
	d.apply("../../migrations/0008_profile_pictures.sql")
	d.must("INSERT INTO profile_pictures (user_id, picture_id, url, png) VALUES (?, ?, ?, ?)",
		sqOwner, sqOther, "original", []byte{1})

	d.endSession()
	s := d.store()
	ctx := t.Context()
	wrote, err := s.SavePicture(ctx, sqOwner, grantSession, now, sqCredential, "replacement", input.Picture{})
	if err != nil || wrote {
		t.Fatalf("replace after logout = %v, %v", wrote, err)
	}
	live, err := s.ClearPicture(ctx, sqOwner, grantSession, now)
	if err != nil || live {
		t.Fatalf("clear after logout = %v, %v", live, err)
	}
	id := mustUserID(t, sqOther)
	got, err := s.ReadPicture(ctx, id)
	if err != nil || !bytes.Equal(got, []byte{1}) {
		t.Fatalf("original picture = %v, %v", got, err)
	}
	d.revokeAccount()
	_, err = s.ReadPicture(ctx, id)
	if !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("read after account revocation = %v", err)
	}
}
