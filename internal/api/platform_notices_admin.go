// Copyright 2025 Interlynk.io
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package api

import (
	"context"
	"encoding/json"
	"time"

	"github.com/interlynk-io/lynk-mcp/internal/graphql"
)

// PlatformNoticeUser is the operator who created or changed a notice.
type PlatformNoticeUser struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Email string `json:"email"`
}

// PlatformNoticeEvent is one write to a notice. FieldChanges maps each changed field to its
// [before, after] values.
type PlatformNoticeEvent struct {
	Action       string              `json:"action"`
	Revision     int                 `json:"revision"`
	FieldChanges json.RawMessage     `json:"fieldChanges"`
	Actor        *PlatformNoticeUser `json:"actor"`
	CreatedAt    time.Time           `json:"createdAt"`
}

// ManagedPlatformNotice is a platform notice as operators see it, with its creator and, from
// GetManagedPlatformNotice, its audit trail. StartsAt and EndsAt belong to maintenance; Title,
// LinkURL and HideAfter to announcements.
type ManagedPlatformNotice struct {
	ID            string                `json:"id"`
	Kind          string                `json:"kind"`
	Status        string                `json:"status"`
	Revision      int                   `json:"revision"`
	Description   *string               `json:"description"`
	VisibleFrom   *time.Time            `json:"visibleFrom"`
	VisibleUntil  *time.Time            `json:"visibleUntil"`
	StartsAt      *time.Time            `json:"startsAt,omitempty"`
	EndsAt        *time.Time            `json:"endsAt,omitempty"`
	Title         *string               `json:"title,omitempty"`
	LinkURL       *string               `json:"linkUrl,omitempty"`
	HideAfter     *time.Time            `json:"hideAfter,omitempty"`
	PublishedAt   *time.Time            `json:"publishedAt"`
	RescheduledAt *time.Time            `json:"rescheduledAt"`
	WithdrawnAt   *time.Time            `json:"withdrawnAt"`
	CreatedAt     time.Time             `json:"createdAt"`
	UpdatedAt     time.Time             `json:"updatedAt"`
	Creator       *PlatformNoticeUser   `json:"creator"`
	Events        []PlatformNoticeEvent `json:"events,omitempty"`
}

// ManagedPlatformNoticesResult is one page of notices, newest first.
type ManagedPlatformNoticesResult struct {
	Notices     []ManagedPlatformNotice
	TotalCount  int
	HasNextPage bool
	EndCursor   string
}

// PlatformNoticeFieldError is an error on one input, named by its GraphQL name (e.g. endsAt).
type PlatformNoticeFieldError struct {
	Field   string `json:"field"`
	Message string `json:"message"`
}

// PlatformNoticeMutationResult is a mutation's outcome. On success Errors and FieldErrors are
// empty; Errors repeats the field messages and also holds errors not tied to a field.
type PlatformNoticeMutationResult struct {
	Notice      *ManagedPlatformNotice
	DeletedID   string
	Errors      []string
	FieldErrors []PlatformNoticeFieldError
}

type platformNoticePayload struct {
	PlatformNotice *ManagedPlatformNotice     `json:"platformNotice"`
	DeletedID      string                     `json:"deletedId"`
	Errors         []string                   `json:"errors"`
	FieldErrors    []PlatformNoticeFieldError `json:"fieldErrors"`
}

func (p platformNoticePayload) result() *PlatformNoticeMutationResult {
	return &PlatformNoticeMutationResult{
		Notice:      p.PlatformNotice,
		DeletedID:   p.DeletedID,
		Errors:      p.Errors,
		FieldErrors: p.FieldErrors,
	}
}

// CanManagePlatformNotices reports whether the caller may manage platform notices.
func (c *Client) CanManagePlatformNotices(ctx context.Context) (bool, error) {
	var result struct {
		OrganizationUser *struct {
			User struct {
				CanManagePlatformNotices bool `json:"canManagePlatformNotices"`
			} `json:"user"`
		} `json:"organizationUser"`
	}

	if err := c.gql.Execute(ctx, graphql.CanManagePlatformNoticesQuery, nil, &result); err != nil {
		return false, err
	}

	return result.OrganizationUser != nil && result.OrganizationUser.User.CanManagePlatformNotices, nil
}

// ListManagedPlatformNotices lists every notice, newest first.
func (c *Client) ListManagedPlatformNotices(ctx context.Context, first int, after string) (*ManagedPlatformNoticesResult, error) {
	vars := map[string]interface{}{"first": first}
	if after != "" {
		vars["after"] = after
	}

	var result struct {
		PlatformNoticesAdmin struct {
			TotalCount int `json:"totalCount"`
			PageInfo   struct {
				HasNextPage bool   `json:"hasNextPage"`
				EndCursor   string `json:"endCursor"`
			} `json:"pageInfo"`
			Nodes []ManagedPlatformNotice `json:"nodes"`
		} `json:"platformNoticesAdmin"`
	}

	if err := c.gql.Execute(ctx, graphql.PlatformNoticesAdminQuery, vars, &result); err != nil {
		return nil, err
	}

	page := result.PlatformNoticesAdmin
	return &ManagedPlatformNoticesResult{
		Notices:     page.Nodes,
		TotalCount:  page.TotalCount,
		HasNextPage: page.PageInfo.HasNextPage,
		EndCursor:   page.PageInfo.EndCursor,
	}, nil
}

// GetManagedPlatformNotice reads one notice with its audit trail, or nil when there is none with
// that id.
func (c *Client) GetManagedPlatformNotice(ctx context.Context, id string) (*ManagedPlatformNotice, error) {
	var result struct {
		PlatformNotice *ManagedPlatformNotice `json:"platformNotice"`
	}

	if err := c.gql.Execute(ctx, graphql.PlatformNoticeAdminQuery, map[string]interface{}{"id": id}, &result); err != nil {
		return nil, err
	}

	return result.PlatformNotice, nil
}

// CreatePlatformNotice saves a draft of the given kind. fields uses the GraphQL input names.
func (c *Client) CreatePlatformNotice(ctx context.Context, kind string, fields map[string]interface{}) (*PlatformNoticeMutationResult, error) {
	input := map[string]interface{}{"kind": kind}
	for name, value := range fields {
		input[name] = value
	}

	var result struct {
		Payload platformNoticePayload `json:"platformNoticeCreate"`
	}
	if err := c.gql.Execute(ctx, graphql.PlatformNoticeCreateMutation, map[string]interface{}{"input": input}, &result); err != nil {
		return nil, err
	}
	return result.Payload.result(), nil
}

// UpdatePlatformNotice edits a notice. fields uses the GraphQL input names and holds only the
// fields to change; a nil value clears that field.
func (c *Client) UpdatePlatformNotice(ctx context.Context, id string, fields map[string]interface{}) (*PlatformNoticeMutationResult, error) {
	input := map[string]interface{}{"id": id}
	for name, value := range fields {
		input[name] = value
	}

	var result struct {
		Payload platformNoticePayload `json:"platformNoticeUpdate"`
	}
	if err := c.gql.Execute(ctx, graphql.PlatformNoticeUpdateMutation, map[string]interface{}{"input": input}, &result); err != nil {
		return nil, err
	}
	return result.Payload.result(), nil
}

// PublishPlatformNotice publishes a draft.
func (c *Client) PublishPlatformNotice(ctx context.Context, id string) (*PlatformNoticeMutationResult, error) {
	var result struct {
		Payload platformNoticePayload `json:"platformNoticePublish"`
	}
	if err := c.gql.Execute(ctx, graphql.PlatformNoticePublishMutation, map[string]interface{}{"id": id}, &result); err != nil {
		return nil, err
	}
	return result.Payload.result(), nil
}

// WithdrawPlatformNotice withdraws a published notice.
func (c *Client) WithdrawPlatformNotice(ctx context.Context, id string) (*PlatformNoticeMutationResult, error) {
	var result struct {
		Payload platformNoticePayload `json:"platformNoticeCancel"`
	}
	if err := c.gql.Execute(ctx, graphql.PlatformNoticeCancelMutation, map[string]interface{}{"id": id}, &result); err != nil {
		return nil, err
	}
	return result.Payload.result(), nil
}

// DeletePlatformNotice deletes a draft.
func (c *Client) DeletePlatformNotice(ctx context.Context, id string) (*PlatformNoticeMutationResult, error) {
	var result struct {
		Payload platformNoticePayload `json:"platformNoticeDelete"`
	}
	if err := c.gql.Execute(ctx, graphql.PlatformNoticeDeleteMutation, map[string]interface{}{"id": id}, &result); err != nil {
		return nil, err
	}
	return result.Payload.result(), nil
}
