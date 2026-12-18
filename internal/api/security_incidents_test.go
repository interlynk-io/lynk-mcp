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
	"reflect"
	"strings"
	"testing"

	"github.com/interlynk-io/lynk-mcp/internal/graphql"
)

func TestAddSecurityIncidentMarkers_PreservesVersionRangeErrors(t *testing.T) {
	message := `Version range version_range_unparseable. Leading = in constraint "=1"; write exact versions without =. Example: vers:deb/>=1.0|<2.0.`
	payload, _ := json.Marshal(map[string]interface{}{"addSecurityIncidentMarkers": map[string]interface{}{"errors": []string{message, "second complete error"}}})
	gql := &fakeGraphQLExecutor{pages: []string{string(payload)}}
	result, err := (&Client{gql: gql}).AddSecurityIncidentMarkers(context.Background(), "incident", nil)
	if err != nil || !reflect.DeepEqual(result.Errors, []string{message, "second complete error"}) {
		t.Fatalf("result=%#v err=%v", result, err)
	}
}

func TestPublishSecurityIncidentRuleRevision_PreservesRangeReview(t *testing.T) {
	for _, attestation := range []interface{}{nil, false, true} {
		for _, message := range []string{"range_dry_run_review_missing", "match_methods_mismatch"} {
			input := map[string]interface{}{"revisionId": "revision", "ruleEvidence": true, "markerRelevance": true, "matchMethods": true, "coverageLimits": true}
			if attestation != nil {
				input["rangeDryRunReviewed"] = attestation
			}
			payload, _ := json.Marshal(map[string]interface{}{"publishSecurityIncidentRuleRevision": map[string]interface{}{"errors": []string{message}}})
			gql := &fakeGraphQLExecutor{pages: []string{string(payload)}}
			result, err := (&Client{gql: gql}).PublishSecurityIncidentRuleRevision(context.Background(), input)
			if err != nil || !reflect.DeepEqual(gql.requests[0]["input"], input) || !reflect.DeepEqual(result.Errors, []string{message}) {
				t.Fatalf("input=%#v result=%#v err=%v", gql.requests, result, err)
			}
		}
	}
}

func TestAddSecurityIncidentMarkers_PreservesCpeInput(t *testing.T) {
	escaped := ` cpe:2.3:a:vendor:product\:name:1.2.3:*:*:*:*:*:literal\*\?:* `
	empty := ""
	inputs := []SecurityIncidentMarkerInput{{MarkerType: "component_identity", Cpe: &escaped}, {MarkerType: "component_identity", Cpe: &empty}, {MarkerType: "component_identity"}}
	gql := &fakeGraphQLExecutor{pages: []string{`{"addSecurityIncidentMarkers":{"markers":[],"errors":[]}}`}}
	if _, err := (&Client{gql: gql}).AddSecurityIncidentMarkers(context.Background(), "incident", inputs); err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(gql.requests[0])
	if err != nil {
		t.Fatal(err)
	}
	var variables struct {
		Markers []map[string]interface{} `json:"markers"`
	}
	if err := json.Unmarshal(encoded, &variables); err != nil {
		t.Fatal(err)
	}
	for i, want := range []map[string]interface{}{{"markerType": "component_identity", "cpe": escaped}, {"markerType": "component_identity", "cpe": ""}, {"markerType": "component_identity"}} {
		if !reflect.DeepEqual(variables.Markers[i], want) {
			t.Fatalf("marker %d = %#v, want %#v", i, variables.Markers[i], want)
		}
	}
}

func TestSecurityIncidentMarkers_MapsNullableCpeAndEvaluability(t *testing.T) {
	for _, cpe := range []interface{}{nil, `cpe:2.3:a:vendor:product\:name:1.2.3:*:*:*:*:*:*:*`} {
		for _, evaluable := range []bool{true, false} {
			var reason interface{}
			if !evaluable {
				reason = "no_reviewed_rule"
			}
			payload, err := json.Marshal(map[string]interface{}{"markers": []interface{}{map[string]interface{}{"cpe": cpe, "evaluable": evaluable, "notEvaluableReason": reason}}, "errors": []string{}})
			if err != nil {
				t.Fatal(err)
			}
			for _, operation := range []string{"securityIncident", "addSecurityIncidentMarkers", "withdrawSecurityIncidentMarkers"} {
				gql := &fakeGraphQLExecutor{pages: []string{`{"` + operation + `":` + string(payload) + `}`}}
				client := &Client{gql: gql}
				var markers []SecurityIncidentMarker
				switch operation {
				case "securityIncident":
					result, err := client.GetSecurityIncident(context.Background(), "incident")
					if err != nil {
						t.Fatal(err)
					}
					markers = result.Markers
				case "addSecurityIncidentMarkers":
					result, err := client.AddSecurityIncidentMarkers(context.Background(), "incident", nil)
					if err != nil {
						t.Fatal(err)
					}
					markers = result.Markers
				case "withdrawSecurityIncidentMarkers":
					result, err := client.WithdrawSecurityIncidentMarkers(context.Background(), "incident", []string{"marker"})
					if err != nil {
						t.Fatal(err)
					}
					markers = result.Markers
				}
				if len(markers) != 1 {
					t.Fatalf("%s markers = %#v", operation, markers)
				}
				marker := markers[0]
				var gotCpe, gotReason interface{}
				if marker.Cpe != nil {
					gotCpe = *marker.Cpe
				}
				if marker.NotEvaluableReason != nil {
					gotReason = *marker.NotEvaluableReason
				}
				if gotCpe != cpe || marker.Evaluable != evaluable || gotReason != reason {
					t.Fatalf("%s marker = %#v", operation, marker)
				}
				for _, field := range []string{"\n\t\tcpe\n", "evaluable", "notEvaluableReason"} {
					if !strings.Contains(strings.ReplaceAll(gql.queries[0], "\t\t\t\t\t", "\t\t"), field) {
						t.Errorf("%s query omits %q", operation, field)
					}
				}
			}
		}
	}
}

func TestAddSecurityIncidentMarkers_MapsInputsErrorsAndSavedPurl(t *testing.T) {
	tests := []struct {
		name       string
		inputs     []SecurityIncidentMarkerInput
		response   string
		wantErrors []string
		wantPurls  []string
	}{
		{
			name:   "validation_errors",
			inputs: []SecurityIncidentMarkerInput{{MarkerType: "component_identity", Purl: "pkg:pypi/name-space/foo@1#sub"}},
			response: `{"addSecurityIncidentMarkers":{"markers":null,"errors":[
				"Purl unsupported_subpath. Remove the subpath from the package URL.",
				"Purl prohibited_namespace. Remove the namespace because this package URL type prohibits it."
			]}}`,
			wantErrors: []string{
				"Purl unsupported_subpath. Remove the subpath from the package URL.",
				"Purl prohibited_namespace. Remove the namespace because this package URL type prohibits it.",
			},
		},
		{
			name: "saved_purls",
			inputs: []SecurityIncidentMarkerInput{
				{MarkerType: "component_identity", Purl: "pkg:deb/debian/package@1?Distro=debian-12&arch=amd64"},
				{MarkerType: "component_identity", Purl: "pkg:npm/foo@1?vcs_url=git%2Bhttps://github.com/x/foo"},
			},
			response: `{"addSecurityIncidentMarkers":{"markers":[
				{"id":"marker-1","markerType":"component_identity","purl":"pkg:deb/debian/package@1?arch=amd64&distro=debian-12"},
				{"id":"marker-2","markerType":"component_identity","purl":"pkg:npm/foo@1?vcs_url=git%2Bhttps:%2F%2Fgithub.com%2Fx%2Ffoo"}
			],"errors":[]}}`,
			wantErrors: []string{},
			wantPurls: []string{
				"pkg:deb/debian/package@1?arch=amd64&distro=debian-12",
				"pkg:npm/foo@1?vcs_url=git%2Bhttps:%2F%2Fgithub.com%2Fx%2Ffoo",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gql := &fakeGraphQLExecutor{pages: []string{tt.response}}
			client := &Client{gql: gql}
			result, err := client.AddSecurityIncidentMarkers(context.Background(), "incident-1", tt.inputs)
			if err != nil {
				t.Fatalf("AddSecurityIncidentMarkers returned error: %v", err)
			}
			wantVariables := map[string]interface{}{"securityIncidentId": "incident-1", "markers": tt.inputs}
			if len(gql.requests) != 1 || !reflect.DeepEqual(gql.requests[0], wantVariables) {
				t.Fatalf("requests = %#v, want one call with %#v", gql.requests, wantVariables)
			}
			if !reflect.DeepEqual(result.Errors, tt.wantErrors) {
				t.Errorf("errors = %#v, want %#v", result.Errors, tt.wantErrors)
			}
			if len(result.Markers) != len(tt.wantPurls) {
				t.Fatalf("markers = %#v, want %d saved markers", result.Markers, len(tt.wantPurls))
			}
			for i, marker := range result.Markers {
				if marker.Purl != tt.wantPurls[i] {
					t.Errorf("markers[%d].purl = %q, want saved value %q", i, marker.Purl, tt.wantPurls[i])
				}
			}
		})
	}
}

func TestUpdateSecurityIncident_MapsInputsAndResult(t *testing.T) {
	gql := &fakeGraphQLExecutor{
		pages: []string{
			`{
				"updateSecurityIncident": {
					"securityIncident": {
						"id": "incident-1",
						"title": "Updated incident",
						"slug": "updated-incident",
						"summary": "",
						"severity": "critical",
						"status": "active",
						"confidence": "confirmed",
						"recommendedActions": "Rotate tokens",
						"sourceUrls": "",
						"createdAt": "2026-05-01T00:00:00Z",
						"updatedAt": "2026-05-02T00:00:00Z",
						"markers": []
					},
					"errors": []
				}
			}`,
		},
	}
	client := &Client{gql: gql}

	summary := ""
	recommendedActions := "Rotate tokens"
	result, err := client.UpdateSecurityIncident(context.Background(), UpdateSecurityIncidentInput{
		ID:                 "incident-1",
		Summary:            &summary,
		RecommendedActions: &recommendedActions,
	})
	if err != nil {
		t.Fatalf("UpdateSecurityIncident returned error: %v", err)
	}

	request := gql.requests[0]
	if request["id"] != "incident-1" {
		t.Fatalf("id = %#v, want incident-1", request["id"])
	}
	if request["summary"] != "" {
		t.Fatalf("summary = %#v, want empty string", request["summary"])
	}
	if request["recommendedActions"] != "Rotate tokens" {
		t.Fatalf("recommendedActions = %#v, want Rotate tokens", request["recommendedActions"])
	}

	if result.SecurityIncident == nil {
		t.Fatal("expected updated security incident")
	}
	if result.SecurityIncident.ID != "incident-1" || result.SecurityIncident.RecommendedActions != "Rotate tokens" {
		t.Fatalf("unexpected incident: %#v", result.SecurityIncident)
	}
}

func TestWithdrawSecurityIncidentMarkers_MapsInputsAndResults(t *testing.T) {
	gql := &fakeGraphQLExecutor{
		pages: []string{
			`{
				"withdrawSecurityIncidentMarkers": {
					"markers": [
						{
							"id": "marker-1",
							"markerType": "component_identity",
							"purl": "pkg:npm/example@1.0.0",
							"componentName": "",
							"componentVersion": "",
							"githubUrl": "",
							"active": false,
							"addedAt": "2026-05-01T00:00:00Z",
							"withdrawnAt": "2026-05-03T00:00:00Z"
						}
					],
					"errors": []
				}
			}`,
		},
	}
	client := &Client{gql: gql}

	result, err := client.WithdrawSecurityIncidentMarkers(
		context.Background(),
		"incident-1",
		[]string{"marker-1"},
	)
	if err != nil {
		t.Fatalf("WithdrawSecurityIncidentMarkers returned error: %v", err)
	}

	request := gql.requests[0]
	if request["securityIncidentId"] != "incident-1" {
		t.Fatalf("securityIncidentId = %#v, want incident-1", request["securityIncidentId"])
	}
	markerIDs := request["markerIds"].([]string)
	if len(markerIDs) != 1 || markerIDs[0] != "marker-1" {
		t.Fatalf("markerIds = %#v, want marker-1", markerIDs)
	}

	if len(result.Markers) != 1 || result.Markers[0].Active {
		t.Fatalf("unexpected markers: %#v", result.Markers)
	}
	if result.Markers[0].WithdrawnAt == nil {
		t.Fatal("expected withdrawnAt to be mapped")
	}
}

func TestCreateSecurityIncidentUpdate_MapsInputsAndResult(t *testing.T) {
	gql := &fakeGraphQLExecutor{
		pages: []string{
			`{
				"createSecurityIncidentUpdate": {
					"securityIncidentUpdate": {
						"title": "Containment complete",
						"updateType": "status_changed",
						"body": "",
						"occurredAt": "2026-05-03T10:00:00Z"
					},
					"errors": []
				}
			}`,
		},
	}
	client := &Client{gql: gql}

	body := ""
	customerVisible := false
	result, err := client.CreateSecurityIncidentUpdate(context.Background(), CreateSecurityIncidentUpdateInput{
		SecurityIncidentID: "incident-1",
		Title:              "Containment complete",
		UpdateType:         "status_changed",
		OccurredAt:         "2026-05-03T10:00:00Z",
		Body:               &body,
		CustomerVisible:    &customerVisible,
	})
	if err != nil {
		t.Fatalf("CreateSecurityIncidentUpdate returned error: %v", err)
	}

	request := gql.requests[0]
	if request["securityIncidentId"] != "incident-1" || request["updateType"] != "status_changed" {
		t.Fatalf("unexpected update variables: %#v", request)
	}
	if request["body"] != "" || request["customerVisible"] != false {
		t.Fatalf("empty body or false customerVisible not preserved: %#v", request)
	}

	if result.Update == nil {
		t.Fatal("expected timeline update")
	}
	if result.Update.UpdateType != "status_changed" || result.Update.OccurredAt == nil {
		t.Fatalf("unexpected update: %#v", result.Update)
	}
}

func TestGetSecurityIncidentFindings_MapsNestedComponentContext(t *testing.T) {
	gql := &fakeGraphQLExecutor{
		pages: []string{
			`{
				"securityIncident": {
					"id": "incident-1",
					"title": "Supply-chain attack",
					"slug": "supply-chain-attack",
					"status": "active",
					"severity": "high",
					"findings": [
						{
							"id": "finding-1",
							"status": "active",
							"matchMethod": "purl",
							"matchedFields": {"purl": true},
							"firstDetectedAt": "2026-05-01T00:00:00Z",
							"lastConfirmedAt": "2026-05-02T00:00:00Z",
							"isPartSbom": true,
							"component": {
								"id": "component-1",
								"name": "example",
								"version": "1.0.0",
								"kind": "library",
								"purl": "pkg:npm/example@1.0.0",
								"cpes": [],
								"licensesExp": "MIT",
								"group": "npm",
								"primary": false,
								"internal": false,
								"sbomId": "sbom-part-1",
								"updatedAt": "2026-05-02T00:00:00Z",
								"sbom": {
									"id": "sbom-part-1",
									"projectVersion": "1.0.0",
									"project": {
										"id": "project-part-1",
										"name": "library",
										"projectGroupId": "product-1"
									}
								}
							},
							"rootSbom": {
								"id": "sbom-root-1",
								"projectVersion": "2.0.0",
								"project": {
									"id": "project-root-1",
									"name": "service",
									"projectGroupId": "product-1"
								}
							}
						}
					]
				}
			}`,
		},
	}
	client := &Client{gql: gql}

	result, err := client.GetSecurityIncidentFindings(context.Background(), SecurityIncidentFindingsInput{
		IncidentID: "incident-1",
		Statuses:   []string{"active"},
	})
	if err != nil {
		t.Fatalf("GetSecurityIncidentFindings returned error: %v", err)
	}

	request := gql.requests[0]
	if request["id"] != "incident-1" {
		t.Fatalf("id = %#v, want incident-1", request["id"])
	}
	statuses := request["statuses"].([]string)
	if len(statuses) != 1 || statuses[0] != "active" {
		t.Fatalf("statuses = %#v, want active", statuses)
	}

	if result.IncidentID != "incident-1" || len(result.Findings) != 1 {
		t.Fatalf("unexpected result: %#v", result)
	}
	finding := result.Findings[0]
	if finding.Component == nil || finding.Component.Name != "example" {
		t.Fatalf("unexpected component: %#v", finding.Component)
	}
	if finding.RootSbom == nil || finding.RootSbom.Project == nil || finding.RootSbom.Project.Name != "service" {
		t.Fatalf("unexpected root SBOM: %#v", finding.RootSbom)
	}
}

func TestGetSecurityIncidentFindings_PreservesMatchedCpe(t *testing.T) {
	gql := &fakeGraphQLExecutor{pages: []string{`{"securityIncident":{"id":"incident","findings":[
		{
			"matchMethod":"cpe",
			"matchedFields":{"cpe":"cpe:2.3:a:openssl:openssl:3.0.1:*:*:*:*:*:*:*","rule_revision_ids":["revision"]},
			"component":{"version":"display"}
		}
	]}}`}}
	result, err := (&Client{gql: gql}).GetSecurityIncidentFindings(context.Background(), SecurityIncidentFindingsInput{IncidentID: "incident"})
	if err != nil || len(result.Findings) != 1 {
		t.Fatalf("result=%#v err=%v", result, err)
	}
	want := map[string]interface{}{"cpe": "cpe:2.3:a:openssl:openssl:3.0.1:*:*:*:*:*:*:*", "rule_revision_ids": []interface{}{"revision"}}
	if !strings.Contains(gql.queries[0], "matchedFields") || !reflect.DeepEqual(result.Findings[0].MatchedFields, want) {
		t.Fatalf("findings=%#v", result.Findings)
	}
}

func TestSuppressSecurityIncidentFinding_MapsInputsAndFinding(t *testing.T) {
	gql := &fakeGraphQLExecutor{
		pages: []string{
			`{
				"suppressSecurityIncidentFinding": {
					"finding": {
						"id": "finding-1",
						"status": "suppressed",
						"matchMethod": "purl",
						"matchedFields": {},
						"firstDetectedAt": "2026-05-01T00:00:00Z",
						"isPartSbom": false,
						"component": null,
						"rootSbom": null
					},
					"errors": []
				}
			}`,
		},
	}
	client := &Client{gql: gql}

	result, err := client.SuppressSecurityIncidentFinding(context.Background(), SuppressSecurityIncidentFindingInput{
		FindingID: "finding-1",
		Reason:    "False positive",
	})
	if err != nil {
		t.Fatalf("SuppressSecurityIncidentFinding returned error: %v", err)
	}

	request := gql.requests[0]
	if request["findingId"] != "finding-1" || request["reason"] != "False positive" {
		t.Fatalf("unexpected suppression variables: %#v", request)
	}
	if result.Finding == nil || result.Finding.Status != "suppressed" {
		t.Fatalf("unexpected finding: %#v", result.Finding)
	}
}

func TestAddSecurityIncidentMarkers_PreservesCpeValidationErrors(t *testing.T) {
	messages := []string{
		"Cpe unparseable_cpe. Enter a CPE 2.3 formatted string with 13 colon-separated components; escape literal colons as \\:.",
		"Cpe unsupported_cpe_format. CPE 2.2 URIs are not supported; use the CPE 2.3 formatted string.",
		"Cpe cpe_pattern_not_exact. Remove wildcard characters; exact indicators allow only a whole-field * (ANY) or - (NA).",
		"Cpe cpe_part_invalid. Use part a, o, or h.",
		"Cpe cpe_identity_missing. Enter a concrete vendor and product.",
		"Cpe cpe_version_not_exact. Enter a concrete version; use range rules for version ranges.",
		"Cpe cpe_with_purl. Author the CPE and the package URL as separate markers.",
		"Cpe cpe_with_name_version. Remove the component name and version; a CPE marker matches by CPE only.",
		"Cpe cpe_marker_type_invalid. Use marker type component_identity for CPE markers.",
		"Cpe invalid_cpe_escape. Escape only punctuation with \\; letters and digits cannot be escaped.",
	}
	payload, err := json.Marshal(map[string]interface{}{"addSecurityIncidentMarkers": map[string]interface{}{"errors": messages}})
	if err != nil {
		t.Fatal(err)
	}
	gql := &fakeGraphQLExecutor{pages: []string{string(payload)}}
	result, err := (&Client{gql: gql}).AddSecurityIncidentMarkers(context.Background(), "incident", nil)
	if err != nil || !reflect.DeepEqual(result.Errors, messages) {
		t.Fatalf("result=%#v err=%v", result, err)
	}
}

func TestAddSecurityIncidentMarkers_PreservesVersionRangeInput(t *testing.T) {
	escaped := ` vers:deb/>=1%3A1|<1%3A2 `
	empty := ""
	cpe, intdot := "cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*", "vers:intdot/>=3.0.0|<3.0.16"
	inputs := []SecurityIncidentMarkerInput{
		{MarkerType: "component_identity", Cpe: &cpe, VersionRange: &intdot},
		{MarkerType: "component_identity", VersionRange: &escaped},
		{MarkerType: "component_identity", VersionRange: &empty},
		{MarkerType: "component_identity"},
	}
	gql := &fakeGraphQLExecutor{pages: []string{`{"addSecurityIncidentMarkers":{"markers":[],"errors":[]}}`}}
	if _, err := (&Client{gql: gql}).AddSecurityIncidentMarkers(context.Background(), "incident", inputs); err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(gql.requests[0])
	if err != nil {
		t.Fatal(err)
	}
	var variables struct {
		Markers []map[string]interface{} `json:"markers"`
	}
	if err := json.Unmarshal(encoded, &variables); err != nil {
		t.Fatal(err)
	}
	for i, want := range []map[string]interface{}{
		{"markerType": "component_identity", "cpe": cpe, "versionRange": intdot},
		{"markerType": "component_identity", "versionRange": escaped},
		{"markerType": "component_identity", "versionRange": ""},
		{"markerType": "component_identity"},
	} {
		if !reflect.DeepEqual(variables.Markers[i], want) {
			t.Fatalf("marker %d = %#v, want %#v", i, variables.Markers[i], want)
		}
	}
}

func TestSecurityIncidentMarkers_MapsNullableVersionRangeAndEvaluability(t *testing.T) {
	for _, versionRange := range []interface{}{nil, `vers:deb/>=1:1|<1:2`} {
		for _, evaluable := range []bool{true, false} {
			var reason interface{}
			if !evaluable {
				reason = "no_reviewed_rule"
			}
			payload, err := json.Marshal(map[string]interface{}{"markers": []interface{}{map[string]interface{}{"versionRange": versionRange, "evaluable": evaluable, "notEvaluableReason": reason}}, "errors": []string{}})
			if err != nil {
				t.Fatal(err)
			}
			for _, operation := range []string{"securityIncident", "addSecurityIncidentMarkers", "withdrawSecurityIncidentMarkers"} {
				gql := &fakeGraphQLExecutor{pages: []string{`{"` + operation + `":` + string(payload) + `}`}}
				client := &Client{gql: gql}
				var markers []SecurityIncidentMarker
				switch operation {
				case "securityIncident":
					result, err := client.GetSecurityIncident(context.Background(), "incident")
					if err != nil {
						t.Fatal(err)
					}
					markers = result.Markers
				case "addSecurityIncidentMarkers":
					result, err := client.AddSecurityIncidentMarkers(context.Background(), "incident", nil)
					if err != nil {
						t.Fatal(err)
					}
					markers = result.Markers
				case "withdrawSecurityIncidentMarkers":
					result, err := client.WithdrawSecurityIncidentMarkers(context.Background(), "incident", []string{"marker"})
					if err != nil {
						t.Fatal(err)
					}
					markers = result.Markers
				}
				if len(markers) != 1 {
					t.Fatalf("%s markers = %#v", operation, markers)
				}
				marker := markers[0]
				var gotVersionRange, gotReason interface{}
				if marker.VersionRange != nil {
					gotVersionRange = *marker.VersionRange
				}
				if marker.NotEvaluableReason != nil {
					gotReason = *marker.NotEvaluableReason
				}
				if gotVersionRange != versionRange || marker.Evaluable != evaluable || gotReason != reason {
					t.Fatalf("%s marker = %#v", operation, marker)
				}
				for _, field := range []string{"\n\t\tversionRange\n", "evaluable", "notEvaluableReason"} {
					if !strings.Contains(strings.ReplaceAll(gql.queries[0], "\t\t\t\t\t", "\t\t"), field) {
						t.Errorf("%s query omits %q", operation, field)
					}
				}
			}
		}
	}
}

func TestSecurityIncident_ReviewAndClosureDocuments(t *testing.T) {
	gql := &fakeGraphQLExecutor{pages: []string{`{"securityIncident":null}`, `{"closeSecurityIncidentInvestigation":{"errors":["Not authorized","second"],"investigation":null}}`}}
	c := &Client{gql: gql}
	review, err := c.GetSecurityIncidentReviewItems(context.Background(), "i")
	if err != nil || review != nil {
		t.Fatalf("review=%v err=%v", review, err)
	}
	closed, err := c.CloseSecurityIncidentInvestigation(context.Background(), CloseSecurityIncidentInvestigationInput{IncidentID: "i", Disposition: "accepted_risk", Evidence: " raw "})
	if err != nil || closed.Investigation != nil || !reflect.DeepEqual(closed.Errors, []string{"Not authorized", "second"}) {
		t.Fatalf("close=%v err=%v", closed, err)
	}
	want := []map[string]interface{}{{"id": "i"}, {"incidentId": "i", "disposition": "accepted_risk", "evidence": " raw "}}
	if !reflect.DeepEqual(gql.requests, want) {
		t.Fatal(gql.requests)
	}
	for i, doc := range []string{
		`query SecurityIncidentReviewItems($id: Uuid!) { securityIncident(id: $id) { id findingReviewItems } }`,
		`mutation CloseSecurityIncidentInvestigation($incidentId: Uuid!, $disposition: String!, $evidence: String!) {
 closeSecurityIncidentInvestigation(input: { incidentId: $incidentId, disposition: $disposition, evidence: $evidence }) {
 errors investigation { status closedAt closedBy disposition evidence } } }`,
	} {
		if !reflect.DeepEqual(strings.Fields(gql.queries[i]), strings.Fields(doc)) {
			t.Fatal(gql.queries[i])
		}
	}
}

func TestSecurityIncident_IsolatesSelections(t *testing.T) {
	for _, doc := range []string{graphql.SecurityIncidentsQuery, graphql.SecurityIncidentCreateMutation, graphql.SecurityIncidentUpdateMutation, graphql.SecurityIncidentPublishMutation, graphql.SecurityIncidentSuppressFindingMutation, graphql.SecurityIncidentQuery, graphql.SecurityIncidentFindingsQuery} {
		if strings.Contains(doc, "findingReviewItems") || strings.Contains(doc, "investigation") != (doc == graphql.SecurityIncidentQuery) || strings.Contains(doc, "actionableReason") != (doc == graphql.SecurityIncidentFindingsQuery) || strings.Contains(doc, "actionableFinding") != (doc == graphql.SecurityIncidentFindingsQuery) {
			t.Fatal(doc)
		}
	}
	if !strings.Contains(graphql.SecurityIncidentQuery, "orgImpactState { investigation { status closedAt closedBy disposition evidence } }") || !strings.Contains(graphql.SecurityIncidentFindingsQuery, "actionableFinding { id }") {
		t.Fatal("missing detail fields")
	}
}
