// Package userregistry is a minimal client for the cloud-user-registry
// internal endpoints this service needs: asking whether a user is currently a
// member of a group, and whether a user is a platform admin.
// appliance-registry has no access to that service's database, so this is
// how it learns who may access an appliance owned by a group, and who may use
// its admin endpoints.
package userregistry

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

type User struct {
	ID       int64  `json:"id"`
	Username string `json:"username"`
	Name     string `json:"name"`
	Surname  string `json:"surname"`
	Email    string `json:"email"`
}

// Access is cloud-user-registry's answer. User is only set when IsMember is
// true.
type Access struct {
	IsMember bool  `json:"isMember"`
	User     *User `json:"user,omitempty"`
}

type Client interface {
	GetGroupMember(ctx context.Context, groupID int64, userID int64) (Access, error)
	IsPlatformAdmin(ctx context.Context, userID int64) (bool, error)
}

type httpClient struct {
	baseURL    string
	tokenPath  string
	httpClient *http.Client
}

// NewClient returns a Client for cloud-user-registry's internal listener at
// baseURL. It authenticates with this pod's own projected Kubernetes
// ServiceAccount token, read from tokenPath.
func NewClient(baseURL string, tokenPath string) Client {
	return httpClient{baseURL: baseURL, tokenPath: tokenPath, httpClient: &http.Client{Timeout: 10 * time.Second}}
}

func (c httpClient) GetGroupMember(ctx context.Context, groupID int64, userID int64) (Access, error) {
	var out Access
	err := c.get(ctx, fmt.Sprintf("/service/cloud-user-registry-internal/v0/groups/%s/members/%s", strconv.FormatInt(groupID, 10), strconv.FormatInt(userID, 10)), &out)
	return out, err
}

func (c httpClient) IsPlatformAdmin(ctx context.Context, userID int64) (bool, error) {
	var out struct {
		PlatformAdmin bool `json:"platformAdmin"`
	}
	err := c.get(ctx, fmt.Sprintf("/service/cloud-user-registry-internal/v0/users/%s/platform-admin", strconv.FormatInt(userID, 10)), &out)
	return out.PlatformAdmin, err
}

// get calls an internal cloud-user-registry endpoint and decodes its JSON
// answer into out.
func (c httpClient) get(ctx context.Context, path string, out interface{}) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+path, nil)
	if err != nil {
		return err
	}
	// Read on every call rather than cached: kubelet rotates a projected
	// ServiceAccount token's contents in place.
	token, err := os.ReadFile(c.tokenPath)
	if err != nil {
		return fmt.Errorf("failed to read service account token: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(token)))

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("cloud-user-registry %s failed with status %d: %s", path, resp.StatusCode, string(body))
	}
	return json.Unmarshal(body, out)
}
