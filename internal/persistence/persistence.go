package persistence

import (
	"context"
	"time"
)

type ApplianceStatus string

const (
	// StatusPending: created via registration, not yet claimed. Has no
	// working cloud-connect credentials.
	StatusPending ApplianceStatus = "pending"
	// StatusActive: claimed, has valid cloud-connect credentials and a
	// cloud-side cloud-connect-server provisioned for it.
	StatusActive ApplianceStatus = "active"
	// StatusRevoked: access withdrawn. Credentials are no longer valid and
	// the hostname is freed for reuse.
	StatusRevoked ApplianceStatus = "revoked"
)

// Appliance represents one physical/local Huemie install - see the
// README's "Appliance" model. GroupID refers to a Group owned by
// cloud-user-registry; this service has no access to that database and
// can't validate the id beyond "well-formed", so authorization on top of
// GroupID is limited to "does the caller's use token carry this group id",
// not "is the caller an admin of it" - see the README's "Architecture"
// section for why.
type Appliance struct {
	ID            int64
	Name          string
	HostnameLabel string
	GroupID       int64
	Status        ApplianceStatus
	CreatedAt     time.Time
	ClaimedAt     *time.Time
	LastSeenAt    *time.Time
}

// ClaimToken is the single-use, appliance-scoped bootstrap credential
// described in the README's "Claim token" model. Only its hash is
// persisted; the raw value is returned once, at issue time, and never
// stored.
type ClaimToken struct {
	ApplianceID int64
	TokenHash   string
	ExpiresAt   time.Time
}

// EnrollExchangeCode is the single-use, browser-facing credential described
// in migrations/V002.sql. ClaimTokenHash pins it to the claim token that
// existed at issuance time - see that migration's comment.
type EnrollExchangeCode struct {
	ApplianceID    int64
	CodeHash       string
	ClaimTokenHash string
	ExpiresAt      time.Time
}

// LoginCode is the single-use credential issued to a browser when a cloud
// user logs in to an appliance - see migrations/V003.sql.
type LoginCode struct {
	CodeHash    string
	ApplianceID int64
	UserID      int64
	ExpiresAt   time.Time
}

// ApplianceFilter narrows ListAppliancesForGroup. A non-empty Status matches
// only that status (and takes precedence over IncludeRevoked); otherwise
// revoked appliances are omitted unless IncludeRevoked is set.
type ApplianceFilter struct {
	Status         ApplianceStatus
	IncludeRevoked bool
}

// ApplianceRegistryDB is the full persistence surface this service needs.
// It is intentionally one interface rather than several small ones (unlike
// cloud-user-registry's split) because every handler in this service
// touches both appliances and claim tokens.
type ApplianceRegistryDB interface {
	// CreateAppliance inserts a new pending Appliance. Callers are expected
	// to retry with a different hostnameLabel on a duplicate-label error,
	// since labels are generated with a random suffix specifically to make
	// collisions rare but not impossible.
	CreateAppliance(ctx context.Context, name string, hostnameLabel string, groupID int64) (Appliance, error)
	GetAppliance(ctx context.Context, id int64) (Appliance, error)
	ListAppliancesForGroup(ctx context.Context, groupID int64, filter ApplianceFilter) ([]Appliance, error)
	ListAppliancesByStatus(ctx context.Context, status ApplianceStatus) ([]Appliance, error)
	// ListAllAppliances lists the appliances of every Group, for platform
	// admins. filter applies as in ListAppliancesForGroup.
	ListAllAppliances(ctx context.Context, filter ApplianceFilter) ([]Appliance, error)
	// DeleteAppliance removes an appliance row together with its claim
	// token, exchange code and login codes (ON DELETE CASCADE). It returns
	// sql.ErrNoRows if there is no such appliance. It does not touch the
	// cloud-side Secret; callers revoke first.
	DeleteAppliance(ctx context.Context, id int64) error
	SetApplianceStatus(ctx context.Context, id int64, status ApplianceStatus) error
	// MarkApplianceClaimed moves an Appliance from pending to active and
	// stamps claimedAt, in one statement so the two never drift apart.
	MarkApplianceClaimed(ctx context.Context, id int64) error

	// SaveClaimToken replaces any existing claim token for applianceID -
	// re-issuing invalidates whatever token existed before, per the
	// README's "Registration" and "Claiming" sections.
	SaveClaimToken(ctx context.Context, applianceID int64, tokenHash string, expiresAt time.Time) error
	GetClaimToken(ctx context.Context, applianceID int64) (ClaimToken, error)
	DeleteClaimToken(ctx context.Context, applianceID int64) error

	// SaveEnrollExchangeCode replaces any existing exchange code for
	// applianceID, mirroring SaveClaimToken's re-issue-invalidates-prior
	// behavior.
	SaveEnrollExchangeCode(ctx context.Context, applianceID int64, codeHash string, claimTokenHash string, expiresAt time.Time) error
	GetEnrollExchangeCode(ctx context.Context, applianceID int64) (EnrollExchangeCode, error)
	DeleteEnrollExchangeCode(ctx context.Context, applianceID int64) error

	// SetApplianceSecretHash stores (or, with nil, clears) the hash of the
	// appliance's current secret.
	SetApplianceSecretHash(ctx context.Context, applianceID int64, hash *string) error
	// GetApplianceSecretHash returns the stored secret hash, or "" if the
	// appliance has none.
	GetApplianceSecretHash(ctx context.Context, applianceID int64) (string, error)

	// SaveLoginCode stores a new login code. Expired codes are pruned as a
	// side effect.
	SaveLoginCode(ctx context.Context, codeHash string, applianceID int64, userID int64, expiresAt time.Time) error
	// ConsumeLoginCode atomically returns and deletes the code for
	// applianceID, or sql.ErrNoRows if there is none. It does not check
	// expiry; the caller must.
	ConsumeLoginCode(ctx context.Context, codeHash string, applianceID int64) (LoginCode, error)
}
