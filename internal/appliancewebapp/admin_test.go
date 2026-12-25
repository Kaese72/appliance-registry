package appliancewebapp

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"testing"

	"github.com/Kaese72/appliance-registry/internal/persistence"
)

func (d *fakeDB) SetApplianceStatus(_ context.Context, id int64, status persistence.ApplianceStatus) error {
	if id != d.appliance.ID || d.deleted {
		return sql.ErrNoRows
	}
	d.appliance.Status = status
	return nil
}

func (d *fakeDB) DeleteAppliance(_ context.Context, id int64) error {
	if id != d.appliance.ID || d.deleted {
		return sql.ErrNoRows
	}
	d.deleted = true
	return nil
}

func (d *fakeDB) ListAllAppliances(_ context.Context, _ persistence.ApplianceFilter) ([]persistence.Appliance, error) {
	return []persistence.Appliance{d.appliance}, nil
}

// recordingSecretWriter records which cloud-connect secrets were deleted.
type recordingSecretWriter struct {
	fakeSecretWriter
	deleted   []int64
	deleteErr error
}

func (w *recordingSecretWriter) DeleteApplianceSecret(_ context.Context, id int64) error {
	if w.deleteErr != nil {
		return w.deleteErr
	}
	w.deleted = append(w.deleted, id)
	return nil
}

const platformAdminID = 1

func newAdminHarness(t *testing.T) (harness, *recordingSecretWriter) {
	t.Helper()
	h := newHarness(t)
	h.reg.admins = map[int64]bool{platformAdminID: true}
	writer := &recordingSecretWriter{}
	h.app.secretWriter = writer
	return h, writer
}

type adminListInput = struct {
	Authorization  string `header:"Authorization"`
	Status         string `query:"status"`
	IncludeRevoked bool   `query:"includeRevoked"`
}

type adminDeleteInput = struct {
	Authorization string `header:"Authorization"`
	ApplianceID   int64  `path:"applianceId"`
}

func TestAdminEndpointsRequirePlatformAdmin(t *testing.T) {
	h, writer := newAdminHarness(t)
	for name, tc := range map[string]struct {
		header string
		want   int
	}{
		"no token": {header: "", want: http.StatusUnauthorized},
		// A member of the appliance's own Group is still not a platform admin.
		"group member": {header: h.useToken(t, 7, 10), want: http.StatusForbidden},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := h.app.AdminListAppliances(context.Background(), &adminListInput{Authorization: tc.header}); statusOf(err) != tc.want {
				t.Fatalf("list: got %v, want status %d", err, tc.want)
			}
			if _, err := h.app.AdminDeleteAppliance(context.Background(), &adminDeleteInput{Authorization: tc.header, ApplianceID: 1}); statusOf(err) != tc.want {
				t.Fatalf("delete: got %v, want status %d", err, tc.want)
			}
		})
	}
	if h.db.deleted || len(writer.deleted) != 0 || h.db.appliance.Status != persistence.StatusActive {
		t.Fatal("a refused delete changed something")
	}
}

func TestAdminEndpointsFailClosedWhenUserRegistryIsDown(t *testing.T) {
	h, _ := newAdminHarness(t)
	h.reg.err = errors.New("connection refused")
	_, err := h.app.AdminDeleteAppliance(context.Background(), &adminDeleteInput{Authorization: h.useToken(t, platformAdminID, 99), ApplianceID: 1})
	if statusOf(err) != http.StatusBadGateway {
		t.Fatalf("got %v, want 502", err)
	}
	if h.db.deleted {
		t.Fatal("deleted without confirming platform admin")
	}
}

func TestAdminListAppliancesIncludesGroup(t *testing.T) {
	h, _ := newAdminHarness(t)
	res, err := h.app.AdminListAppliances(context.Background(), &adminListInput{Authorization: h.useToken(t, platformAdminID, 99)})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Body) != 1 || res.Body[0].ID != 1 || res.Body[0].GroupID != 10 {
		t.Fatalf("got %+v", res.Body)
	}
}

func TestAdminDeleteApplianceRevokesThenDeletes(t *testing.T) {
	h, writer := newAdminHarness(t)
	// The admin's own group (99) does not own the appliance; that doesn't matter.
	if _, err := h.app.AdminDeleteAppliance(context.Background(), &adminDeleteInput{Authorization: h.useToken(t, platformAdminID, 99), ApplianceID: 1}); err != nil {
		t.Fatal(err)
	}
	if h.db.appliance.Status != persistence.StatusRevoked {
		t.Fatalf("status %q, want revoked", h.db.appliance.Status)
	}
	if len(writer.deleted) != 1 || writer.deleted[0] != 1 {
		t.Fatalf("deleted secrets %v, want [1]", writer.deleted)
	}
	if !h.db.deleted {
		t.Fatal("appliance row not deleted")
	}
}

func TestAdminDeleteApplianceKeepsTheRowIfTheSecretCanNotBeRemoved(t *testing.T) {
	h, writer := newAdminHarness(t)
	writer.deleteErr = errors.New("apiserver down")
	_, err := h.app.AdminDeleteAppliance(context.Background(), &adminDeleteInput{Authorization: h.useToken(t, platformAdminID, 99), ApplianceID: 1})
	if statusOf(err) != http.StatusInternalServerError {
		t.Fatalf("got %v, want 500", err)
	}
	// Revoked (so its tunnel is down), but still listed so the delete can be retried.
	if h.db.deleted {
		t.Fatal("row deleted although its secret is still in the cluster")
	}
	if h.db.appliance.Status != persistence.StatusRevoked {
		t.Fatalf("status %q, want revoked", h.db.appliance.Status)
	}
}

func TestAdminDeleteUnknownAppliance(t *testing.T) {
	h, _ := newAdminHarness(t)
	_, err := h.app.AdminDeleteAppliance(context.Background(), &adminDeleteInput{Authorization: h.useToken(t, platformAdminID, 99), ApplianceID: 42})
	if statusOf(err) != http.StatusNotFound {
		t.Fatalf("got %v, want 404", err)
	}
}
