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
	"time"

	"github.com/interlynk-io/lynk-mcp/internal/graphql"
)

// Platform notice kinds and statuses, as the API spells them.
const (
	PlatformNoticeKindMaintenance  = "MAINTENANCE"
	PlatformNoticeKindAnnouncement = "ANNOUNCEMENT"

	PlatformNoticeStatusPublished = "PUBLISHED"
	PlatformNoticeStatusCancelled = "CANCELLED"
)

// PlatformNotice is a maintenance window or an announcement. StartsAt and EndsAt are set only for
// maintenance; Title, LinkURL and HideAfter only for announcements.
type PlatformNotice struct {
	ID            string     `json:"id"`
	Kind          string     `json:"kind"`
	Status        string     `json:"status"`
	Revision      int        `json:"revision"`
	Description   string     `json:"description"`
	VisibleFrom   *time.Time `json:"visibleFrom"`
	VisibleUntil  *time.Time `json:"visibleUntil"`
	RescheduledAt *time.Time `json:"rescheduledAt"`
	WithdrawnAt   *time.Time `json:"withdrawnAt"`
	StartsAt      *time.Time `json:"startsAt"`
	EndsAt        *time.Time `json:"endsAt"`
	Title         string     `json:"title"`
	LinkURL       string     `json:"linkUrl"`
	HideAfter     *time.Time `json:"hideAfter"`
}

// PlatformNotices is the list of notices visible now and the server time the backend filtered
// them by.
type PlatformNotices struct {
	ServerTime time.Time        `json:"serverTime"`
	Notices    []PlatformNotice `json:"notices"`
}

// GetPlatformNotices reads the platform notices visible now. It works with any token.
func (c *Client) GetPlatformNotices(ctx context.Context) (*PlatformNotices, error) {
	var result struct {
		PlatformNotices PlatformNotices `json:"platformNotices"`
	}

	if err := c.gql.Execute(ctx, graphql.PlatformNoticesQuery, nil, &result); err != nil {
		return nil, err
	}

	return &result.PlatformNotices, nil
}
