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

// CanManagePlatformNoticesQuery tells whether the caller is an admin of the Interlynk operator
// organization, who alone may manage platform notices.
const CanManagePlatformNoticesQuery = `
query CanManagePlatformNotices {
	organizationUser {
		user {
			canManagePlatformNotices
		}
	}
}
`

const managedPlatformNoticeFields = `
	__typename
	id
	kind
	status
	revision
	description
	visibleFrom
	visibleUntil
	publishedAt
	rescheduledAt
	withdrawnAt
	createdAt
	updatedAt
	creator { id name email }
	... on MaintenanceNotice { startsAt endsAt }
	... on Announcement { title linkUrl hideAfter }
`

// PlatformNoticesAdminQuery lists every platform notice, newest first (operators only).
const PlatformNoticesAdminQuery = `
query PlatformNoticesAdmin($first: Int, $after: String) {
	platformNoticesAdmin(first: $first, after: $after) {
		totalCount
		pageInfo { hasNextPage endCursor }
		nodes {` + managedPlatformNoticeFields + `}
	}
}
`

// PlatformNoticeAdminQuery reads one platform notice with its audit trail (operators only).
const PlatformNoticeAdminQuery = `
query PlatformNotice($id: Uuid!) {
	platformNotice(id: $id) {` + managedPlatformNoticeFields + `
		events {
			action
			revision
			fieldChanges
			actor { id name email }
			createdAt
		}
	}
}
`

const platformNoticePayloadFields = `
	errors
	fieldErrors { field message }
`

// PlatformNoticeCreateMutation saves a draft notice.
const PlatformNoticeCreateMutation = `
mutation PlatformNoticeCreate($input: PlatformNoticeCreateInput!) {
	platformNoticeCreate(input: $input) {
		platformNotice {` + managedPlatformNoticeFields + `}` + platformNoticePayloadFields + `
	}
}
`

// PlatformNoticeUpdateMutation edits a notice. A field left out of the input is unchanged; one
// sent as null is cleared.
const PlatformNoticeUpdateMutation = `
mutation PlatformNoticeUpdate($input: PlatformNoticeUpdateInput!) {
	platformNoticeUpdate(input: $input) {
		platformNotice {` + managedPlatformNoticeFields + `}` + platformNoticePayloadFields + `
	}
}
`

// PlatformNoticePublishMutation publishes a draft.
const PlatformNoticePublishMutation = `
mutation PlatformNoticePublish($id: Uuid!) {
	platformNoticePublish(input: { id: $id }) {
		platformNotice {` + managedPlatformNoticeFields + `}` + platformNoticePayloadFields + `
	}
}
`

// PlatformNoticeCancelMutation withdraws a published notice: maintenance becomes CANCELLED, an
// announcement TAKEN_DOWN.
const PlatformNoticeCancelMutation = `
mutation PlatformNoticeCancel($id: Uuid!) {
	platformNoticeCancel(input: { id: $id }) {
		platformNotice {` + managedPlatformNoticeFields + `}` + platformNoticePayloadFields + `
	}
}
`

// PlatformNoticeDeleteMutation deletes a draft.
const PlatformNoticeDeleteMutation = `
mutation PlatformNoticeDelete($id: Uuid!) {
	platformNoticeDelete(input: { id: $id }) {
		deletedId` + platformNoticePayloadFields + `
	}
}
`
