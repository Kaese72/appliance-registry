package appliancewebapp

import (
	"context"
	"database/sql"

	"github.com/Kaese72/appliance-registry/internal/logging"
	"github.com/Kaese72/appliance-registry/internal/persistence"
	"github.com/Kaese72/appliance-registry/restmodels"
	"github.com/Kaese72/cloud-user-registry/cloudtoken"
	"github.com/danielgtaylor/huma/v2"
)

// requirePlatformAdmin verifies the caller's use token and asks
// cloud-user-registry whether they are a platform admin - see the README's
// "Platform admins". It asks on every call rather than trusting the token,
// so taking the flag away takes effect immediately.
func (app webApp) requirePlatformAdmin(ctx context.Context, authHeader string) error {
	userID, _, err := cloudtoken.FromAuthHeader(app.publicKey, authHeader)
	if err != nil {
		return huma.Error401Unauthorized("invalid or expired token")
	}
	platformAdmin, err := app.userRegistry.IsPlatformAdmin(ctx, userID)
	if err != nil {
		logging.ErrorErr(err, ctx)
		return huma.Error502BadGateway("failed to check platform admin")
	}
	if !platformAdmin {
		return huma.Error403Forbidden("platform admin required")
	}
	return nil
}

// AdminListAppliances lists the appliances of every Group, with the same
// status/includeRevoked filters as ListAppliances.
func (app webApp) AdminListAppliances(ctx context.Context, input *struct {
	Authorization  string `header:"Authorization"`
	Status         string `query:"status"`
	IncludeRevoked bool   `query:"includeRevoked"`
}) (*struct {
	Body []restmodels.AdminApplianceResponse
}, error) {
	if err := app.requirePlatformAdmin(ctx, input.Authorization); err != nil {
		return nil, err
	}
	appliances, err := app.persistence.ListAllAppliances(ctx, persistence.ApplianceFilter{
		Status:         persistence.ApplianceStatus(input.Status),
		IncludeRevoked: input.IncludeRevoked,
	})
	if err != nil {
		logging.ErrorErr(err, ctx)
		return nil, huma.Error500InternalServerError("failed to list appliances")
	}
	out := make([]restmodels.AdminApplianceResponse, 0, len(appliances))
	for _, a := range appliances {
		out = append(out, restmodels.AdminApplianceResponse{ApplianceResponse: app.toApplianceResponse(a), GroupID: a.GroupID})
	}
	return &struct {
		Body []restmodels.AdminApplianceResponse
	}{Body: out}, nil
}

// AdminDeleteAppliance deletes an appliance of any Group outright. Unlike
// Revoke, which keeps the row (and so its history), this removes it and
// everything hanging off it.
//
// It first does what Revoke does, so the appliance drops out of the
// ArgoCD plugin's active list (pruning its cloud-connect-server) and its
// cloud-connect-secret is removed. Each step is safe to repeat, so a call
// that fails half-way can simply be retried.
func (app webApp) AdminDeleteAppliance(ctx context.Context, input *struct {
	Authorization string `header:"Authorization"`
	ApplianceID   int64  `path:"applianceId"`
}) (*struct{}, error) {
	if err := app.requirePlatformAdmin(ctx, input.Authorization); err != nil {
		return nil, err
	}
	appliance, err := app.persistence.GetAppliance(ctx, input.ApplianceID)
	if err != nil {
		if err == sql.ErrNoRows {
			return nil, huma.Error404NotFound("appliance not found")
		}
		logging.ErrorErr(err, ctx)
		return nil, huma.Error500InternalServerError("failed to look up appliance")
	}
	if appliance.Status != persistence.StatusRevoked {
		if err := app.persistence.SetApplianceStatus(ctx, appliance.ID, persistence.StatusRevoked); err != nil {
			logging.ErrorErr(err, ctx)
			return nil, huma.Error500InternalServerError("failed to revoke appliance")
		}
	}
	if err := app.secretWriter.DeleteApplianceSecret(ctx, appliance.ID); err != nil {
		logging.ErrorErr(err, ctx)
		return nil, huma.Error500InternalServerError("failed to remove cloud-connect secret")
	}
	if err := app.persistence.DeleteAppliance(ctx, appliance.ID); err != nil && err != sql.ErrNoRows {
		logging.ErrorErr(err, ctx)
		return nil, huma.Error500InternalServerError("failed to delete appliance")
	}
	return &struct{}{}, nil
}
