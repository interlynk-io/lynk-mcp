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
	"reflect"
	"testing"

	"github.com/interlynk-io/lynk-mcp/internal/graphql"
)

func TestCanManagePlatformNotices_ReadsFlagAndTreatsNoUserAsFalse(t *testing.T) {
	for page, want := range map[string]bool{
		`{"organizationUser": {"user": {"canManagePlatformNotices": true}}}`: true,
		`{"organizationUser": null}`:                                         false,
	} {
		got, err := (&Client{gql: &fakeGraphQLExecutor{pages: []string{page}}}).CanManagePlatformNotices(context.Background())
		if err != nil || got != want {
			t.Fatalf("page %s: got %v, %v; want %v", page, got, err, want)
		}
	}
}

func TestUpdatePlatformNotice_SendsOnlyChangedFieldsWithNullForCleared(t *testing.T) {
	gql := &fakeGraphQLExecutor{pages: []string{`{"platformNoticeUpdate": {"platformNotice": {"id": "n1", "kind": "ANNOUNCEMENT", "status": "PUBLISHED", "revision": 3, "createdAt": "2026-12-01T00:00:00Z", "updatedAt": "2026-12-02T00:00:00Z"}, "errors": [], "fieldErrors": []}}`}}

	result, err := (&Client{gql: gql}).UpdatePlatformNotice(context.Background(), "n1", map[string]interface{}{"title": "New", "linkUrl": nil})
	if err != nil {
		t.Fatalf("UpdatePlatformNotice: %v", err)
	}

	want := map[string]interface{}{"input": map[string]interface{}{"id": "n1", "title": "New", "linkUrl": nil}}
	if gql.queries[0] != graphql.PlatformNoticeUpdateMutation || !reflect.DeepEqual(gql.requests[0], want) {
		t.Fatalf("variables = %v, want %v", gql.requests[0], want)
	}
	if result.Notice == nil || result.Notice.Revision != 3 {
		t.Fatalf("notice = %+v", result.Notice)
	}
}

func TestPublishPlatformNotice_MapsFieldErrors(t *testing.T) {
	gql := &fakeGraphQLExecutor{pages: []string{`{"platformNoticePublish": {"platformNotice": null, "errors": ["Title can't be blank"], "fieldErrors": [{"field": "title", "message": "can't be blank"}]}}`}}

	result, err := (&Client{gql: gql}).PublishPlatformNotice(context.Background(), "n1")
	if err != nil {
		t.Fatalf("PublishPlatformNotice: %v", err)
	}

	want := []PlatformNoticeFieldError{{Field: "title", Message: "can't be blank"}}
	if result.Notice != nil || !reflect.DeepEqual(result.FieldErrors, want) || len(result.Errors) != 1 {
		t.Fatalf("result = %+v", result)
	}
}

func TestGetManagedPlatformNotice_ReadsEventsAndNilForMissing(t *testing.T) {
	gql := &fakeGraphQLExecutor{pages: []string{
		`{"platformNotice": {"id": "n1", "kind": "MAINTENANCE", "status": "DRAFT", "revision": 1, "createdAt": "2026-12-01T00:00:00Z", "updatedAt": "2026-12-01T00:00:00Z",
		  "events": [{"action": "CREATED", "revision": 1, "fieldChanges": {"description": [null, "Upgrade"]}, "actor": {"id": "u1", "name": "Op", "email": "op@example.com"}, "createdAt": "2026-12-01T00:00:00Z"}]}}`,
		`{"platformNotice": null}`,
	}}
	client := &Client{gql: gql}

	notice, err := client.GetManagedPlatformNotice(context.Background(), "n1")
	if err != nil || len(notice.Events) != 1 || notice.Events[0].Actor.Name != "Op" || string(notice.Events[0].FieldChanges) != `{"description": [null, "Upgrade"]}` {
		t.Fatalf("notice = %+v, err = %v", notice, err)
	}

	missing, err := client.GetManagedPlatformNotice(context.Background(), "gone")
	if err != nil || missing != nil {
		t.Fatalf("missing = %+v, err = %v", missing, err)
	}
}
