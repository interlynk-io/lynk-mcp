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

package graphql

// PlatformNoticesQuery reads the platform notices visible now. The field is public, so it must be
// sent as its own operation: the backend treats a request as public only when every top-level
// field in it is.
const PlatformNoticesQuery = `
query PlatformNotices {
	platformNotices {
		serverTime
		notices {
			__typename
			id
			kind
			status
			revision
			description
			visibleFrom
			visibleUntil
			rescheduledAt
			withdrawnAt
			... on MaintenanceNotice { startsAt endsAt }
			... on Announcement { title linkUrl hideAfter }
		}
	}
}
`
