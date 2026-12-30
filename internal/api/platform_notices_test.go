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
	"testing"
	"time"

	"github.com/interlynk-io/lynk-mcp/internal/graphql"
)

func TestGetPlatformNotices_MapsMaintenanceAndAnnouncementFields(t *testing.T) {
	gql := &fakeGraphQLExecutor{pages: []string{`{
		"platformNotices": {
			"serverTime": "2026-12-30T10:00:00Z",
			"notices": [
				{"__typename": "MaintenanceNotice", "id": "m1", "kind": "MAINTENANCE", "status": "PUBLISHED", "revision": 2,
				 "description": "Database upgrade.", "rescheduledAt": "2026-12-29T09:00:00Z", "withdrawnAt": null,
				 "startsAt": "2026-12-30T14:00:00Z", "endsAt": "2026-12-30T16:00:00Z"},
				{"__typename": "Announcement", "id": "a1", "kind": "ANNOUNCEMENT", "status": "PUBLISHED", "revision": 1,
				 "description": null, "title": "SPDX 3", "linkUrl": "https://interlynk.io", "hideAfter": "2027-01-30T00:00:00Z"}
			]
		}
	}`}}

	result, err := (&Client{gql: gql}).GetPlatformNotices(context.Background())
	if err != nil {
		t.Fatalf("GetPlatformNotices: %v", err)
	}
	if gql.queries[0] != graphql.PlatformNoticesQuery {
		t.Fatal("GetPlatformNotices did not send PlatformNoticesQuery")
	}

	if !result.ServerTime.Equal(time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)) || len(result.Notices) != 2 {
		t.Fatalf("result = %+v", result)
	}
	maintenance, announcement := result.Notices[0], result.Notices[1]
	if maintenance.StartsAt == nil || maintenance.EndsAt == nil || maintenance.RescheduledAt == nil || maintenance.WithdrawnAt != nil {
		t.Fatalf("maintenance times = %+v", maintenance)
	}
	if announcement.Title != "SPDX 3" || announcement.LinkURL != "https://interlynk.io" || announcement.HideAfter == nil || announcement.Description != "" {
		t.Fatalf("announcement = %+v", announcement)
	}
}
