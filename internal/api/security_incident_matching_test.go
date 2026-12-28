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
	"errors"
	"reflect"
	"strings"
	"testing"
)

func TestMatchingMutations_MapsInputsAndErrors(t *testing.T) {
	for _, op := range []struct {
		field, inputType string
		input            map[string]interface{}
		call             func(*Client, context.Context, map[string]interface{}) (*SecurityIncidentMatchResult, error)
	}{
		{"runSecurityIncidentMatchComparison", "RunMatchComparisonInput!", map[string]interface{}{
			"organizationIds": []string{"org"}, "incidentIds": []string{"incident"},
			"draftMarker": map[string]interface{}{"cpe": "cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*", "versionRange": "vers:intdot/>=3.0.0|<3.0.16"},
		}, (*Client).RunSecurityIncidentMatchComparison},
		{"approveSecurityIncidentMatchMethod", "ApproveMatchMethodInput!", map[string]interface{}{"matchMethod": "CPE_RANGE", "runId": "run"}, (*Client).ApproveSecurityIncidentMatchMethod},
		{"revokeSecurityIncidentMatchMethod", "RevokeMatchMethodInput!", map[string]interface{}{"matchMethod": "CPE_RANGE"}, (*Client).RevokeSecurityIncidentMatchMethod},
	} {
		t.Run(op.field, func(t *testing.T) {
			for _, code := range []string{"", "comparison_is_draft_preview", "comparison_not_completed", "comparison_scope_diagnostic", "comparison_incident_subset", "method_not_compared", "expectations_missing", "history_not_preserved", "catalog_changed", "lookup_index_missing", "already_approved", "reviewer_missing", "not_approved", "variant_markers_active"} {
				payload := map[string]interface{}{"runId": "run", "status": "pending", "approval": map[string]interface{}{"reviewerEmail": "operator@example.org", "catalogDigest": "digest"}, "variantMarkers": []interface{}{map[string]interface{}{"id": "variant", "purl": "pkg:deb/x@1"}}, "errors": []string{}}
				if code != "" {
					payload["errors"] = []string{code, "full second error"}
				}
				encoded, _ := json.Marshal(map[string]interface{}{op.field: payload})
				gql := &fakeGraphQLExecutor{pages: []string{string(encoded)}}
				input := op.input
				result, err := op.call(&Client{gql: gql}, context.Background(), input)
				if err != nil {
					t.Fatal(err)
				}
				want, _ := json.Marshal(payload)
				got, _ := json.Marshal(result)
				var expected SecurityIncidentMatchResult
				_ = json.Unmarshal(want, &expected)
				if !reflect.DeepEqual(*result, expected) || !reflect.DeepEqual(gql.requests[0], map[string]interface{}{"input": input}) {
					t.Fatalf("result=%s input=%#v", got, gql.requests)
				}
				if !strings.Contains(gql.queries[0], "$input: "+op.inputType) || !strings.Contains(gql.queries[0], op.field+"(input: $input)") {
					t.Fatal(gql.queries[0])
				}
			}
			want := errors.New("GraphQL: permission denied")
			if _, err := op.call(&Client{gql: errGraphQLExecutor{err: want}}, context.Background(), nil); !errors.Is(err, want) {
				t.Fatal(err)
			}
		})
	}
}

func TestGetMatchComparison_OptsIntoOneReport(t *testing.T) {
	for _, tt := range []struct {
		name     string
		include  bool
		incident string
		selected bool
	}{{"metadata", false, "", false}, {"no_opt_in", false, "a", false}, {"missing_incident", true, "", false}, {"download", true, "a", true}} {
		t.Run(tt.name, func(t *testing.T) {
			run := map[string]interface{}{"runId": "run", "kind": "DRAFT_PREVIEW", "status": "failed", "inventoryScope": "DIAGNOSTIC", "diagnostic": true, "unitsCompleted": 2, "unitsTotal": 3, "catalogSnapshot": map[string]interface{}{"a": 1}, "catalogDigest": "digest", "baseline": map[string]interface{}{"today": 1}, "baselineDate": "2026-12-01", "summary": map[string]interface{}{"methods": map[string]interface{}{}}, "sample": []interface{}{1}, "draftMarker": map[string]interface{}{"cpe": "bad"}, "error": "invalid_cpe"}
			download := map[string]interface{}{"ready": true, "filename": "a.ndjson"}
			reports := []interface{}{map[string]interface{}{"incidentId": "a", "download": download}}
			if tt.selected {
				download["content"] = "a bytes"
			} else {
				reports = append(reports, map[string]interface{}{"incidentId": "b", "download": map[string]interface{}{"ready": false}})
			}
			run["reports"] = reports
			payload, _ := json.Marshal(map[string]interface{}{"securityIncidentMatchComparison": run})
			gql := &fakeGraphQLExecutor{pages: []string{string(payload)}}
			result, err := (&Client{gql: gql}).GetSecurityIncidentMatchComparison(context.Background(), "run", tt.incident, tt.include)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(gql.queries[0], "contentType content") != tt.selected || strings.Contains(gql.queries[0], "reports(incidentId: $reportIncidentId)") != tt.selected {
				t.Fatal(gql.queries[0])
			}
			wantVars := map[string]interface{}{"runId": "run"}
			if tt.selected {
				wantVars["reportIncidentId"] = "a"
			}
			if !reflect.DeepEqual(gql.requests[0], wantVars) {
				t.Fatal(gql.requests)
			}
			var want map[string]interface{}
			if err := json.Unmarshal(payload, &want); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(result, want["securityIncidentMatchComparison"]) {
				t.Fatal(result)
			}
			for _, field := range strings.Fields("status unitsCompleted unitsTotal inventoryScope diagnostic catalogSnapshot catalogDigest baseline baselineDate summary sample draftMarker reports filename ready error") {
				if !strings.Contains(gql.queries[0], field) {
					t.Errorf("missing %s", field)
				}
			}
		})
	}
}

func TestMatchingReads_MapsFiltersAndApprovals(t *testing.T) {
	gql := &fakeGraphQLExecutor{pages: []string{`{"securityIncidentMatchComparisons":{"nodes":[{"runId":"r","kind":"DRAFT_PREVIEW"}],"pageInfo":{"hasNextPage":true,"endCursor":"cursor"}}}`, `{"securityIncidentMatchingApprovals":[{"matchMethod":"PURL","runId":"r","reviewerEmail":"operator@example.org","approvedAt":"now","revokedAt":"later","catalogDigest":"digest"}]}`}}
	client := &Client{gql: gql}
	input := map[string]interface{}{"kind": "DRAFT_PREVIEW", "incidentId": "incident", "first": 10, "after": "before"}
	runs, err := client.ListSecurityIncidentMatchComparisons(context.Background(), input)
	if err != nil || !reflect.DeepEqual(gql.requests[0], input) || runs["pageInfo"].(map[string]interface{})["endCursor"] != "cursor" {
		t.Fatalf("%#v %v", runs, err)
	}
	if strings.Contains(gql.queries[0], "reports") || strings.Contains(gql.queries[0], " content ") {
		t.Fatal(gql.queries[0])
	}
	approvals, err := client.GetSecurityIncidentMatchingApprovals(context.Background(), true)
	if err != nil || gql.requests[1]["includeRevoked"] != true || approvals[0]["reviewerEmail"] != "operator@example.org" {
		t.Fatalf("%#v %v", approvals, err)
	}
	for _, field := range strings.Fields("matchMethod runId reviewerEmail approvedAt revokedAt catalogDigest approvedBy revokedBy") {
		if !strings.Contains(gql.queries[1], field) {
			t.Errorf("missing %s", field)
		}
	}
}

func TestDryRunResult_MapsDiagnosticScope(t *testing.T) {
	for _, org := range []string{"", "org"} {
		gql := &fakeGraphQLExecutor{pages: []string{`{"securityIncidentDryRunResult":{"inventoryScope":"DIAGNOSTIC","diagnostic":true,"status":"completed"}}`}}
		result, err := (&Client{gql: gql}).GetSecurityIncidentDryRunResult(context.Background(), SecurityIncidentDryRunResultInput{IncidentID: "incident", OrgID: org})
		if err != nil || !result.Diagnostic || result.InventoryScope != "DIAGNOSTIC" || !strings.Contains(gql.queries[0], "inventoryScope diagnostic") {
			t.Fatalf("%#v %v", result, err)
		}
	}
}
