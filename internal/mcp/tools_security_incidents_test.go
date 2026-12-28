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

package mcp

import (
	"context"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/interlynk-io/lynk-mcp/internal/api"
	"github.com/interlynk-io/lynk-mcp/internal/graphql"
	mcpg "github.com/mark3labs/mcp-go/mcp"
)

type incidentRoundTripper func(*http.Request) (*http.Response, error)

func (f incidentRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestSecurityIncidentTools_FirstSeenSchema(t *testing.T) {
	server := NewServer(nil, nil)
	for _, name := range []string{"create_security_incident", "update_security_incident"} {
		t.Run(name, func(t *testing.T) {
			schema := server.mcp.GetTool(name).Tool.InputSchema
			property, ok := schema.Properties["first_seen_at"].(map[string]interface{})
			if !ok || property["type"] != "string" || slices.Contains(schema.Required, "first_seen_at") {
				t.Fatalf("want optional first_seen_at string, got %#v", schema)
			}
			description, _ := property["description"].(string)
			for _, want := range []string{"RFC 3339", "YYYY-MM-DD", "midnight UTC"} {
				if !strings.Contains(description, want) {
					t.Errorf("description %q should mention %q", description, want)
				}
			}
		})
	}
}

func TestSecurityIncidentTools_FirstSeenVariables(t *testing.T) {
	const draftOnlyError = "First seen at can only be changed on draft incidents"
	for _, operation := range []struct {
		tool     string
		mutation string
		args     map[string]interface{}
		vars     map[string]interface{}
	}{
		{"create_security_incident", "createSecurityIncident", map[string]interface{}{"title": "Incident", "severity": "high"}, map[string]interface{}{"title": "Incident", "severity": "high"}},
		{"update_security_incident", "updateSecurityIncident", map[string]interface{}{"id": "incident"}, map[string]interface{}{"id": "incident"}},
	} {
		t.Run(operation.tool, func(t *testing.T) {
			type testCase struct {
				name   string
				input  interface{}
				want   string
				errMsg string
			}
			cases := []testCase{
				{name: "date_time", input: "2026-12-20T10:30:45.125+05:30", want: "2026-12-20T10:30:45.125+05:30"},
				{name: "date", input: "2026-12-20", want: "2026-12-20T00:00:00Z"},
				{name: "omitted"},
				{name: "bad_date", input: "2026-02-30", errMsg: "first_seen_at"},
				{name: "empty", input: "", errMsg: "first_seen_at"},
				{name: "non_string", input: 42, errMsg: "first_seen_at"},
			}
			if operation.mutation == "updateSecurityIncident" {
				cases = append(cases, testCase{
					name:   "api_error",
					input:  "2026-12-20",
					want:   "2026-12-20T00:00:00Z",
					errMsg: "Failed to update security incident: " + draftOnlyError,
				})
			}

			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					args, vars := maps.Clone(operation.args), maps.Clone(operation.vars)
					args["confirm"] = true
					if tc.input != nil {
						args["first_seen_at"] = tc.input
					}
					if tc.want == "" && operation.mutation == "updateSecurityIncident" {
						args["summary"], vars["summary"] = "Edited", "Edited"
					}
					if tc.want != "" {
						vars["firstSeenAt"] = tc.want
					}

					var requests []graphql.Request
					transport := http.DefaultTransport
					t.Cleanup(func() { http.DefaultTransport = transport })
					http.DefaultTransport = incidentRoundTripper(func(req *http.Request) (*http.Response, error) {
						var request graphql.Request
						if err := json.NewDecoder(req.Body).Decode(&request); err != nil {
							return nil, err
						}
						requests = append(requests, request)
						payload := `{"securityIncident":{"id":"incident"},"errors":[]}`
						if tc.name == "api_error" {
							payload = `{"securityIncident":null,"errors":["` + draftOnlyError + `"]}`
						}
						return &http.Response{
							StatusCode: http.StatusOK,
							Body:       io.NopCloser(strings.NewReader(`{"data":{"` + operation.mutation + `":` + payload + `}}`)),
						}, nil
					})

					server := NewServer(api.NewClient("http://example.invalid", "", time.Second), nil)
					result, err := server.mcp.GetTool(operation.tool).Handler(context.Background(), incidentRequest(args))
					if err != nil || result == nil {
						t.Fatalf("result=%#v err=%v", result, err)
					}
					if tc.errMsg != "" {
						if !result.IsError || !strings.Contains(result.Content[0].(mcpg.TextContent).Text, tc.errMsg) {
							t.Errorf("want tool error containing %q, got %#v", tc.errMsg, result)
						}
						if tc.want == "" {
							if len(requests) != 0 {
								t.Errorf("invalid input sent %d API requests", len(requests))
							}
							return
						}
					} else if result.IsError {
						t.Errorf("unexpected tool error: %v", result.Content)
					}
					if len(requests) != 1 {
						t.Fatalf("want one API request, got %d", len(requests))
					}
					request := requests[0]
					if !reflect.DeepEqual(request.Variables, vars) {
						t.Errorf("variables=%#v, want %#v", request.Variables, vars)
					}
					if tc.want != "" {
						for _, want := range []string{"$firstSeenAt: ISO8601DateTime", "firstSeenAt: $firstSeenAt"} {
							if !strings.Contains(request.Query, want) {
								t.Errorf("mutation should contain %q", want)
							}
						}
					} else if operation.mutation == "updateSecurityIncident" && strings.Contains(request.Query, "firstSeenAt: $firstSeenAt") {
						t.Error("omitted update should work with a schema without the firstSeenAt input")
					}
				})
			}
		})
	}
}

func TestHandleAddSecurityIncidentMarkers_PreservesVersionRangeErrors(t *testing.T) {
	message := `Version range version_range_unparseable. Leading = in constraint "=1"; write exact versions without =. Example: vers:deb/>=1.0|<2.0.`
	client := &fakeLynkClient{addIncidentMarkersResult: &api.AddSecurityIncidentMarkersResult{Errors: []string{message, "second complete error"}}}
	request := incidentRequest(map[string]interface{}{"confirm": true, "security_incident_id": "incident", "markers": []interface{}{map[string]interface{}{"marker_type": "component_identity", "purl": "pkg:deb/debian/openssl?distro=bookworm", "version_range": "vers:deb/=1"}}})
	result, err := (&Server{client: client}).handleAddSecurityIncidentMarkers(context.Background(), request)
	if err != nil || !result.IsError || result.Content[0].(mcpg.TextContent).Text != "Failed to add security incident markers: "+message+"; second complete error" {
		t.Fatalf("result=%#v err=%v", result, err)
	}
}

func TestHandlePublishSecurityIncidentRuleRevision_PreservesRangeReview(t *testing.T) {
	for _, attestation := range []interface{}{nil, false, true} {
		for _, message := range []string{"", "range_dry_run_review_missing", "match_methods_mismatch"} {
			args := map[string]interface{}{"confirm": true, "revision_id": "revision", "rule_evidence": true, "marker_relevance": true, "match_methods": true, "coverage_limits": true}
			want := map[string]interface{}{"revisionId": "revision", "ruleEvidence": true, "markerRelevance": true, "matchMethods": true, "coverageLimits": true}
			if attestation != nil {
				args["range_dry_run_reviewed"] = attestation
				want["rangeDryRunReviewed"] = attestation
			}
			client := &incidentVulnerabilityClient{result: &api.SecurityIncidentVulnerabilityResult{Revision: map[string]interface{}{"id": "revision"}}}
			if message != "" {
				client.result.Errors = []string{message, "second complete error"}
			}
			result, err := (&Server{client: client}).handlePublishSecurityIncidentRuleRevision(context.Background(), incidentRequest(args))
			if err != nil || !reflect.DeepEqual(client.input, want) || result.IsError != (message != "") {
				t.Fatalf("input=%#v result=%#v err=%v", client.input, result, err)
			}
			if message != "" && result.Content[0].(mcpg.TextContent).Text != "Failed to publish security incident rule revision: "+message+"; second complete error" {
				t.Fatalf("error=%#v", result.Content)
			}
		}
	}
}

func TestSecurityIncidentTools_DescribesVersionRangeContract(t *testing.T) {
	server := NewServer(nil, nil)
	tool := server.mcp.GetTool("add_security_incident_markers").Tool
	properties := tool.InputSchema.Properties["markers"].(map[string]interface{})["items"].(map[string]interface{})["properties"].(map[string]interface{})
	markers := tool.InputSchema.Properties["markers"].(map[string]interface{})
	if !strings.Contains(markers["description"].(string), "cpe/purl/version_range/component_name/component_version/github_url") {
		t.Fatalf("marker item help=%v", markers["description"])
	}
	property := properties["version_range"].(map[string]interface{})
	if property["type"] != "string" {
		t.Fatalf("range schema=%#v", property)
	}
	for _, text := range []string{
		"component_identity", "versionless pkg:deb", "pkg:deb/debian/openssl?distro=bookworm", "vers:deb/>=1.0|!=1.2-3|<1.4-2",
		"Bare versions are exact", ">/>= and </<=", "!= excludes", "| separates", "ascending Debian version order", "alternating bounds", "vers:deb/>=1|<2|>=3|<4",
		"Whitespace, leading =, empty tokens, duplicate/equal Debian versions and unordered constraints are rejected, not repaired", "* must stand alone", "decode once", "decoded canonical text",
		"unsupported_version_ecosystem:<type>", "wildcard version *", "vers:intdot/>=3.0.0|<3.0.16", "Versioned PURLs and complete name/version pairs are rejected", "binary-package", "epoch/upstream/revision", "bookworm and debian-12 normalize together",
		"ubuntu-22.04", "jammy", "range_release_unresolved", "conditions.distros compares exact spellings", "concrete arch", "published linked rule", "running_on_unsupported", "one installed component", "coverage limits",
		"no distro release constraint", "no upper bound", "* and exclusion-only", "release-scoped exact-only ranges are not broad", "preview_security_incident_draft_marker", "read its report", "broad_range_unreviewed",
		"Missing/wildcard/unparseable installed versions and unresolved releases stay unknown", "without string-order fallback or automatic creation", "Parsing and evaluation stay in lynk-api",
	} {
		if !strings.Contains(property["description"].(string), text) {
			t.Errorf("missing range help %q", text)
		}
	}
	for _, text := range []string{"live and dry-run scans evaluate CPE and range markers only after their match method is approved", "Approving a match method switches live matching for that method and queues rescans", "Until exact PURL matching is approved, the API rejects a second active marker in the same incident that differs only by distro or by case on case-sensitive package types", "evaluable is marker validity in published rule context", "not evidence of artifact applicability or completed dry-run review"} {
		if !strings.Contains(tool.Description, text) {
			t.Errorf("missing tool help %q", text)
		}
	}
	publish := server.mcp.GetTool("publish_security_incident_rule_revision").Tool
	var schema map[string]interface{}
	if err := json.Unmarshal(publish.RawInputSchema, &schema); err != nil {
		t.Fatal(err)
	}
	if got := schema["properties"].(map[string]interface{})["range_dry_run_reviewed"].(map[string]interface{})["type"]; got != "boolean" {
		t.Fatalf("range attestation type=%v", got)
	}
	for _, field := range schema["required"].([]interface{}) {
		if field == "range_dry_run_reviewed" {
			t.Fatal("range attestation must remain optional")
		}
	}
	for _, text := range []string{"recorded dry-run review", "range_dry_run_reviewed=true", "range_dry_run_review_missing", "preview_security_incident_draft_marker", "read its report", "revision being published", "conditions.distros", "open upper tail is always broad"} {
		if !strings.Contains(publish.Description, text) {
			t.Errorf("missing publication help %q", text)
		}
	}
	save := server.mcp.GetTool("save_security_incident_rule_revision").Tool
	if !strings.Contains(save.Description, "Conditions depending on another installed component return running_on_unsupported and belong in coverage limits") {
		t.Fatalf("save help=%s", save.Description)
	}
}

func TestHandleAddSecurityIncidentMarkers_PreservesCpe(t *testing.T) {
	for _, supplied := range []bool{true, false} {
		for _, value := range []string{"", ` cpe:2.3:a:vendor:product\:name:1.2.3:*:*:*:*:*:literal\*\?:* `} {
			marker := map[string]interface{}{"marker_type": "component_identity"}
			want := api.SecurityIncidentMarkerInput{MarkerType: "component_identity"}
			if supplied {
				marker["cpe"] = value
				want.Cpe = &value
			}
			client := &fakeLynkClient{addIncidentMarkersResult: &api.AddSecurityIncidentMarkersResult{Markers: []api.SecurityIncidentMarker{{Cpe: want.Cpe, Evaluable: true}}}}
			args := map[string]interface{}{"confirm": true, "security_incident_id": "incident", "markers": []interface{}{marker}}
			result, err := (&Server{client: client}).handleAddSecurityIncidentMarkers(context.Background(), incidentRequest(args))
			if err != nil || result.IsError || !reflect.DeepEqual(client.addIncidentMarkersInput, []api.SecurityIncidentMarkerInput{want}) {
				t.Fatalf("input=%#v result=%#v err=%v", client.addIncidentMarkersInput, result, err)
			}
			output := toolResultMap(t, result)["markers"].([]interface{})[0].(map[string]interface{})
			var wantCpe interface{}
			if supplied {
				wantCpe = value
			}
			if cpe, exists := output["cpe"]; !exists || cpe != wantCpe || output["evaluable"] != true || output["notEvaluableReason"] != nil {
				t.Fatalf("output=%#v", output)
			}
			for _, confirm := range []interface{}{nil, false, "true"} {
				args["confirm"] = confirm
				guarded, err := (&Server{client: client}).handleAddSecurityIncidentMarkers(context.Background(), incidentRequest(args))
				if err != nil || !guarded.IsError || client.addIncidentMarkersCalls != 1 {
					t.Fatalf("confirm=%v allowed write", confirm)
				}
			}
		}
	}
}

func TestHandleAddSecurityIncidentMarkers_PreservesCpeRange(t *testing.T) {
	cpe := "cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*"
	raw, normalized := "vers:intdot/>=3%2E0.0|<3.0.16", "vers:intdot/>=3.0.0|<3.0.16"
	client := &fakeLynkClient{addIncidentMarkersResult: &api.AddSecurityIncidentMarkersResult{
		Markers: []api.SecurityIncidentMarker{{Cpe: &cpe, VersionRange: &normalized, Evaluable: true}},
	}}
	marker := map[string]interface{}{"marker_type": "component_identity", "cpe": cpe, "version_range": raw}
	args := map[string]interface{}{"confirm": true, "security_incident_id": "incident", "markers": []interface{}{marker}}
	result, err := (&Server{client: client}).handleAddSecurityIncidentMarkers(context.Background(), incidentRequest(args))
	want := []api.SecurityIncidentMarkerInput{{MarkerType: "component_identity", Cpe: &cpe, VersionRange: &raw}}
	if err != nil || result.IsError || !reflect.DeepEqual(client.addIncidentMarkersInput, want) {
		t.Fatalf("input=%#v result=%#v err=%v", client.addIncidentMarkersInput, result, err)
	}
	output := toolResultMap(t, result)["markers"].([]interface{})[0].(map[string]interface{})
	if output["cpe"] != cpe || output["versionRange"] != normalized || output["evaluable"] != true {
		t.Fatalf("saved marker=%#v", output)
	}
}

func TestHandleAddSecurityIncidentMarkers_QualifiesCpeScanBehavior(t *testing.T) {
	client := &fakeLynkClient{addIncidentMarkersResult: &api.AddSecurityIncidentMarkersResult{}}
	request := incidentRequest(map[string]interface{}{"confirm": true, "security_incident_id": "incident", "markers": []interface{}{map[string]interface{}{"marker_type": "component_identity", "cpe": "cpe:2.3:a:vendor:product:1.2.3:*:*:*:*:*:*:*"}}})
	result, err := (&Server{client: client}).handleAddSecurityIncidentMarkers(context.Background(), request)
	if err != nil || result.IsError {
		t.Fatalf("result=%#v err=%v", result, err)
	}
	want := "If the incident is active or resolved, the API queues impact scanning for the added markers. Use preview_security_incident_draft_marker for CPE and range previews; live and dry-run scans evaluate CPE and range markers only after their match method is approved."
	if got := toolResultMap(t, result)["scanBehavior"]; got != want {
		t.Fatalf("scanBehavior=%q, want %q", got, want)
	}
}

func TestHandleAddSecurityIncidentMarkers_ChecksCpeType(t *testing.T) {
	for _, tt := range []struct {
		name  string
		value interface{}
	}{
		{"number", float64(1)},
		{"boolean", true},
		{"array", []interface{}{"cpe"}},
		{"object", map[string]interface{}{"cpe": "value"}},
		{"null", nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			client := &fakeLynkClient{addIncidentMarkersResult: &api.AddSecurityIncidentMarkersResult{}}
			request := incidentRequest(map[string]interface{}{"confirm": true, "security_incident_id": "incident", "markers": []interface{}{
				map[string]interface{}{"marker_type": "component_identity", "purl": "pkg:npm/first@1"},
				map[string]interface{}{"marker_type": "component_identity", "purl": "pkg:npm/second@1", "cpe": tt.value},
			}})
			result, err := (&Server{client: client}).handleAddSecurityIncidentMarkers(context.Background(), request)
			if err != nil {
				t.Fatal(err)
			}
			if tt.value == nil {
				if result.IsError || client.addIncidentMarkersCalls != 1 || client.addIncidentMarkersInput[1].Cpe != nil {
					t.Fatalf("null was not omitted: result=%#v calls=%d inputs=%#v", result, client.addIncidentMarkersCalls, client.addIncidentMarkersInput)
				}
				return
			}
			if !result.IsError || client.addIncidentMarkersCalls != 0 {
				t.Fatalf("invalid cpe allowed write: result=%#v calls=%d", result, client.addIncidentMarkersCalls)
			}
			if got := result.Content[0].(mcpg.TextContent).Text; got != "markers[1].cpe must be a string" {
				t.Fatalf("error=%q", got)
			}
		})
	}
}

func TestSecurityIncidentTools_DescribesCpeContract(t *testing.T) {
	server := NewServer(nil, nil)
	tool := server.mcp.GetTool("add_security_incident_markers").Tool
	properties := tool.InputSchema.Properties["markers"].(map[string]interface{})["items"].(map[string]interface{})["properties"].(map[string]interface{})
	cpe := properties["cpe"].(map[string]interface{})
	if cpe["type"] != "string" {
		t.Fatalf("cpe schema=%#v", cpe)
	}
	for _, text := range []string{"cpe:2.3:a:vendor:product:1.2.3:*:*:*:*:*:*:*", "a, o or h", "Exact CPE requires a concrete version", "With version_range use *", "cannot share a marker with PURL or a complete component name and version", "* means ANY", "- means NA", "case-insensitive", `\:`, `\*`, `\?`, "CPE 2.2", "For exact CPE, only the first CPE is matched by vendor and product", "Later CPEs require exact spelling", "range can evaluate a later related CPE"} {
		if !strings.Contains(cpe["description"].(string), text) {
			t.Errorf("missing help %q", text)
		}
	}
	for _, text := range []string{"operator manage permission", "confirm=true", "preview_security_incident_draft_marker", "live and dry-run scans evaluate CPE and range markers only after their match method is approved"} {
		if !strings.Contains(tool.Description, text) {
			t.Errorf("missing tool help %q", text)
		}
	}
	encoded, err := json.Marshal(server.mcp.GetTool("save_security_incident_rule_revision").Tool)
	if err != nil {
		t.Fatal(err)
	}
	var definition map[string]interface{}
	if err := json.Unmarshal(encoded, &definition); err != nil {
		t.Fatal(err)
	}
	rule := definition["inputSchema"].(map[string]interface{})["properties"].(map[string]interface{})["supported_match_methods"].(map[string]interface{})["description"].(string)
	for _, text := range []string{"purl_range, purl, cpe, cpe_range or their combinations", "validated markers", "match_methods_mismatch", "empty array with marker_ids: []"} {
		if !strings.Contains(rule, text) {
			t.Errorf("missing rule help %q", text)
		}
	}
}

func TestSecurityIncidentHandlers_ReturnNullableCpeAndEvaluability(t *testing.T) {
	cpe := `cpe:2.3:a:vendor:product\:name:1.2.3:*:*:*:*:*:*:*`
	reason := "no_reviewed_rule"
	for _, value := range []*string{nil, &cpe} {
		for _, evaluable := range []bool{true, false} {
			marker := api.SecurityIncidentMarker{Cpe: value, Evaluable: evaluable}
			if !evaluable {
				marker.NotEvaluableReason = &reason
			}
			for _, operation := range []string{"incident", "add", "withdraw"} {
				var result *mcpg.CallToolResult
				var err error
				switch operation {
				case "incident":
					client := &incidentVulnerabilityClient{incident: &api.SecurityIncident{Markers: []api.SecurityIncidentMarker{marker}}}
					result, err = (&Server{client: client}).handleGetSecurityIncident(context.Background(), incidentRequest(map[string]interface{}{"id": "incident"}))
				case "add":
					client := &fakeLynkClient{addIncidentMarkersResult: &api.AddSecurityIncidentMarkersResult{Markers: []api.SecurityIncidentMarker{marker}}}
					result, err = (&Server{client: client}).handleAddSecurityIncidentMarkers(context.Background(), addIncidentMarkersRequest("pkg:npm/foo@1"))
				case "withdraw":
					client := &fakeLynkClient{withdrawMarkersResult: &api.SecurityIncidentMarkersResult{Markers: []api.SecurityIncidentMarker{marker}}}
					result, err = (&Server{client: client}).handleWithdrawSecurityIncidentMarkers(context.Background(), incidentRequest(map[string]interface{}{"confirm": true, "security_incident_id": "incident", "marker_ids": []interface{}{"marker"}}))
				}
				if err != nil || result.IsError {
					t.Fatalf("%s result=%#v err=%v", operation, result, err)
				}
				output := toolResultMap(t, result)["markers"].([]interface{})[0].(map[string]interface{})
				var wantCpe, wantReason interface{}
				if value != nil {
					wantCpe = *value
				}
				if !evaluable {
					wantReason = reason
				}
				got, exists := output["cpe"]
				if !exists || got != wantCpe || output["evaluable"] != evaluable || output["notEvaluableReason"] != wantReason {
					t.Fatalf("%s output=%#v", operation, output)
				}
			}
		}
	}
}

func addIncidentMarkersRequest(purls ...string) mcpg.CallToolRequest {
	markers := make([]interface{}, len(purls))
	for i, purl := range purls {
		markers[i] = map[string]interface{}{"marker_type": "component_identity", "purl": purl}
	}
	return mcpg.CallToolRequest{Params: mcpg.CallToolParams{Arguments: map[string]interface{}{
		"confirm":              true,
		"security_incident_id": "incident-1",
		"markers":              markers,
	}}}
}

func TestHandleAddSecurityIncidentMarkers_APIErrors(t *testing.T) {
	tests := []struct {
		name    string
		purl    string
		message string
	}{
		{
			name:    "unparseable_purl",
			purl:    "pkg:deb/debian/package@1?distro=%GG",
			message: "Purl unparseable_purl. Enter a valid package URL.",
		},
		{
			name:    "unsupported_subpath",
			purl:    "pkg:deb/debian/package@1#sub",
			message: "Purl unsupported_subpath. Remove the subpath from the package URL.",
		},
		{
			name:    "qualifiers_not_preserved",
			purl:    "pkg:npm/foo@1?vcs_url=git+https://github.com/x/foo",
			message: "Purl qualifiers_not_preserved. Percent-encode reserved characters (+ as %2B) and remove empty or duplicate qualifiers.",
		},
		{
			name:    "prohibited_namespace",
			purl:    "pkg:pypi/name-space/foo@1",
			message: "Purl prohibited_namespace. Remove the namespace because this package URL type prohibits it.",
		},
		{
			name:    "canonical_duplicate",
			purl:    "pkg:deb/debian/package@1?distro=debian-12&arch=amd64",
			message: "active security incident marker already exists for this component",
		},
		{
			name:    "legacy_collision",
			purl:    "pkg:npm/Namespace/FOO@1?distro=other",
			message: "active PURL marker has the same legacy matching key; case-only and distro-only variants are deferred",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for _, mode := range []string{"single_marker", "batch"} {
				t.Run(mode, func(t *testing.T) {
					purls := []string{tt.purl}
					if mode == "batch" {
						purls = []string{"pkg:npm/namespace/foo@1?distro=original", tt.purl}
						if tt.name == "canonical_duplicate" {
							purls[0] = "pkg:deb/debian/package@1?distro=debian-12"
						}
					}
					client := &fakeLynkClient{addIncidentMarkersResult: &api.AddSecurityIncidentMarkersResult{
						Errors: []string{tt.message},
					}}
					server := &Server{client: client}

					result, err := server.handleAddSecurityIncidentMarkers(context.Background(), addIncidentMarkersRequest(purls...))
					if err != nil {
						t.Fatalf("handleAddSecurityIncidentMarkers returned error: %v", err)
					}
					if !result.IsError {
						t.Fatal("expected a tool error for the rejected request")
					}
					if len(result.Content) != 1 {
						t.Fatalf("expected one request-level error, got %#v", result.Content)
					}
					text, ok := result.Content[0].(mcpg.TextContent)
					want := "Failed to add security incident markers: " + tt.message
					if !ok || text.Text != want {
						t.Fatalf("tool error = %#v, want %q", result.Content[0], want)
					}
					wantInputs := make([]api.SecurityIncidentMarkerInput, len(purls))
					for i, purl := range purls {
						wantInputs[i] = api.SecurityIncidentMarkerInput{MarkerType: "component_identity", Purl: purl}
					}
					if client.addIncidentMarkersCalls != 1 || client.addIncidentMarkersID != "incident-1" || !reflect.DeepEqual(client.addIncidentMarkersInput, wantInputs) {
						t.Fatalf("API calls = %d, incident = %q, inputs = %#v; want one call for incident-1 with %#v", client.addIncidentMarkersCalls, client.addIncidentMarkersID, client.addIncidentMarkersInput, wantInputs)
					}
				})
			}
		})
	}
}

func TestHandleAddSecurityIncidentMarkers_ReturnSavedPurl(t *testing.T) {
	inputPurl := "pkg:deb/debian/package@1?Distro=debian-12&arch=amd64"
	savedPurl := "pkg:deb/debian/package@1?arch=amd64&distro=debian-12"
	client := &fakeLynkClient{addIncidentMarkersResult: &api.AddSecurityIncidentMarkersResult{
		Markers: []api.SecurityIncidentMarker{{ID: "marker-1", MarkerType: "component_identity", Purl: savedPurl, Active: true}},
	}}
	server := &Server{client: client}

	result, err := server.handleAddSecurityIncidentMarkers(context.Background(), addIncidentMarkersRequest(inputPurl))
	if err != nil {
		t.Fatalf("handleAddSecurityIncidentMarkers returned error: %v", err)
	}
	if result.IsError {
		t.Fatalf("unexpected tool error: %#v", result.Content)
	}
	wantInputs := []api.SecurityIncidentMarkerInput{{MarkerType: "component_identity", Purl: inputPurl}}
	if !reflect.DeepEqual(client.addIncidentMarkersInput, wantInputs) {
		t.Fatalf("API inputs = %#v, want %#v", client.addIncidentMarkersInput, wantInputs)
	}
	output := toolResultMap(t, result)
	markers := output["markers"].([]interface{})
	if len(markers) != 1 || output["totalCount"] != float64(1) {
		t.Fatalf("unexpected markers result: %#v", output)
	}
	marker := markers[0].(map[string]interface{})
	if marker["id"] != "marker-1" || marker["purl"] != savedPurl {
		t.Fatalf("returned marker = %#v, want marker-1 with saved purl %q", marker, savedPurl)
	}
}

func TestHandleAddSecurityIncidentMarkers_PreservesCpeValidationErrors(t *testing.T) {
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
	for _, message := range messages {
		client := &fakeLynkClient{addIncidentMarkersResult: &api.AddSecurityIncidentMarkersResult{Errors: []string{message, "second complete error"}}}
		request := incidentRequest(map[string]interface{}{"confirm": true, "security_incident_id": "incident", "markers": []interface{}{map[string]interface{}{"marker_type": "component_identity", "cpe": "", "purl": "pkg:npm/foo@1", "component_name": "foo", "component_version": "1"}}})
		result, err := (&Server{client: client}).handleAddSecurityIncidentMarkers(context.Background(), request)
		want := "Failed to add security incident markers: " + message + "; second complete error"
		if err != nil || !result.IsError || result.Content[0].(mcpg.TextContent).Text != want {
			t.Fatalf("result=%#v err=%v", result, err)
		}
		input := client.addIncidentMarkersInput[0]
		if input.Cpe == nil || *input.Cpe != "" || input.Purl != "pkg:npm/foo@1" || input.ComponentName != "foo" || input.ComponentVersion != "1" {
			t.Fatalf("conflicting input altered: %#v", input)
		}
	}
}

func TestHandleAddSecurityIncidentMarkers_PreservesVersionRange(t *testing.T) {
	for _, supplied := range []bool{true, false} {
		for _, value := range []string{"", ` vers:deb/>=1%3A1|<1%3A2 `} {
			marker := map[string]interface{}{"marker_type": "component_identity"}
			want := api.SecurityIncidentMarkerInput{MarkerType: "component_identity"}
			if supplied {
				marker["version_range"] = value
				want.VersionRange = &value
			}
			savedRange := want.VersionRange
			canonical := "vers:deb/>=1:1|<1:2"
			if supplied && value != "" {
				savedRange = &canonical
			}
			client := &fakeLynkClient{addIncidentMarkersResult: &api.AddSecurityIncidentMarkersResult{Markers: []api.SecurityIncidentMarker{{VersionRange: savedRange, Evaluable: true}}}}
			args := map[string]interface{}{"confirm": true, "security_incident_id": "incident", "markers": []interface{}{marker}}
			result, err := (&Server{client: client}).handleAddSecurityIncidentMarkers(context.Background(), incidentRequest(args))
			if err != nil || result.IsError || !reflect.DeepEqual(client.addIncidentMarkersInput, []api.SecurityIncidentMarkerInput{want}) {
				t.Fatalf("input=%#v result=%#v err=%v", client.addIncidentMarkersInput, result, err)
			}
			output := toolResultMap(t, result)["markers"].([]interface{})[0].(map[string]interface{})
			var wantVersionRange interface{}
			if savedRange != nil {
				wantVersionRange = *savedRange
			}
			if versionRange, exists := output["versionRange"]; !exists || versionRange != wantVersionRange || output["evaluable"] != true || output["notEvaluableReason"] != nil {
				t.Fatalf("output=%#v", output)
			}
			if _, exists := output["version_range"]; exists {
				t.Fatalf("snake_case output key remains: %#v", output)
			}
			for _, confirm := range []interface{}{nil, false, "true"} {
				args["confirm"] = confirm
				guarded, err := (&Server{client: client}).handleAddSecurityIncidentMarkers(context.Background(), incidentRequest(args))
				if err != nil || !guarded.IsError || client.addIncidentMarkersCalls != 1 {
					t.Fatalf("confirm=%v allowed write", confirm)
				}
			}
		}
	}
}

func TestHandleAddSecurityIncidentMarkers_AcceptsVersionRangeAlias(t *testing.T) {
	for _, tt := range []struct {
		name   string
		fields map[string]interface{}
		want   string
	}{
		{"encoded", map[string]interface{}{"versionRange": " vers:deb/>=1%3A1|<1%3A2 "}, " vers:deb/>=1%3A1|<1%3A2 "},
		{"empty", map[string]interface{}{"versionRange": ""}, ""},
		{"snake_precedence", map[string]interface{}{"version_range": "vers:deb/<2", "versionRange": "vers:deb/<3"}, "vers:deb/<2"},
		{"snake_empty", map[string]interface{}{"version_range": "", "versionRange": "vers:deb/<3"}, ""},
		{"snake_null", map[string]interface{}{"version_range": nil, "versionRange": "vers:deb/<3"}, "vers:deb/<3"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			marker := map[string]interface{}{"marker_type": "component_identity", "purl": "pkg:deb/debian/openssl?distro=bookworm"}
			for key, value := range tt.fields {
				marker[key] = value
			}
			client := &fakeLynkClient{addIncidentMarkersResult: &api.AddSecurityIncidentMarkersResult{}}
			result, err := (&Server{client: client}).handleAddSecurityIncidentMarkers(context.Background(), incidentRequest(map[string]interface{}{"confirm": true, "security_incident_id": "incident", "markers": []interface{}{marker}}))
			if err != nil || result.IsError || client.addIncidentMarkersCalls != 1 {
				t.Fatalf("result=%#v err=%v calls=%d", result, err, client.addIncidentMarkersCalls)
			}
			input := client.addIncidentMarkersInput[0]
			if input.VersionRange == nil || *input.VersionRange != tt.want || input.ComponentVersion != "" {
				t.Fatalf("input=%#v want range=%q", input, tt.want)
			}
		})
	}
}

func TestSecurityIncidentHandlers_ReturnNullableVersionRangeAndEvaluability(t *testing.T) {
	versionRange := `vers:deb/>=1:1|<1:2`
	reason := "no_reviewed_rule"
	for _, value := range []*string{nil, &versionRange} {
		for _, evaluable := range []bool{true, false} {
			marker := api.SecurityIncidentMarker{VersionRange: value, Evaluable: evaluable}
			if !evaluable {
				marker.NotEvaluableReason = &reason
			}
			for _, operation := range []string{"incident", "add", "withdraw"} {
				var result *mcpg.CallToolResult
				var err error
				switch operation {
				case "incident":
					client := &incidentVulnerabilityClient{incident: &api.SecurityIncident{Markers: []api.SecurityIncidentMarker{marker}}}
					result, err = (&Server{client: client}).handleGetSecurityIncident(context.Background(), incidentRequest(map[string]interface{}{"id": "incident"}))
				case "add":
					client := &fakeLynkClient{addIncidentMarkersResult: &api.AddSecurityIncidentMarkersResult{Markers: []api.SecurityIncidentMarker{marker}}}
					result, err = (&Server{client: client}).handleAddSecurityIncidentMarkers(context.Background(), addIncidentMarkersRequest("pkg:npm/foo@1"))
				case "withdraw":
					client := &fakeLynkClient{withdrawMarkersResult: &api.SecurityIncidentMarkersResult{Markers: []api.SecurityIncidentMarker{marker}}}
					result, err = (&Server{client: client}).handleWithdrawSecurityIncidentMarkers(context.Background(), incidentRequest(map[string]interface{}{"confirm": true, "security_incident_id": "incident", "marker_ids": []interface{}{"marker"}}))
				}
				if err != nil || result.IsError {
					t.Fatalf("%s result=%#v err=%v", operation, result, err)
				}
				output := toolResultMap(t, result)["markers"].([]interface{})[0].(map[string]interface{})
				var wantVersionRange, wantReason interface{}
				if value != nil {
					wantVersionRange = *value
				}
				if !evaluable {
					wantReason = reason
				}
				got, exists := output["versionRange"]
				if !exists || got != wantVersionRange || output["evaluable"] != evaluable || output["notEvaluableReason"] != wantReason {
					t.Fatalf("%s output=%#v", operation, output)
				}
				if _, exists := output["version_range"]; exists {
					t.Fatalf("%s returned snake_case range: %#v", operation, output)
				}
			}
		}
	}
}

func TestHandleAddSecurityIncidentMarkers_ChecksVersionRangeType(t *testing.T) {
	for _, tt := range []struct {
		name  string
		value interface{}
	}{
		{"number", float64(1)},
		{"boolean", true},
		{"array", []interface{}{"version_range"}},
		{"object", map[string]interface{}{"version_range": "value"}},
		{"null", nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			client := &fakeLynkClient{addIncidentMarkersResult: &api.AddSecurityIncidentMarkersResult{}}
			request := incidentRequest(map[string]interface{}{"confirm": true, "security_incident_id": "incident", "markers": []interface{}{
				map[string]interface{}{"marker_type": "component_identity", "purl": "pkg:npm/first@1"},
				map[string]interface{}{"marker_type": "component_identity", "purl": "pkg:npm/second@1", "version_range": tt.value},
			}})
			result, err := (&Server{client: client}).handleAddSecurityIncidentMarkers(context.Background(), request)
			if err != nil {
				t.Fatal(err)
			}
			if tt.value == nil {
				if result.IsError || client.addIncidentMarkersCalls != 1 || client.addIncidentMarkersInput[1].VersionRange != nil {
					t.Fatalf("null was not omitted: result=%#v calls=%d inputs=%#v", result, client.addIncidentMarkersCalls, client.addIncidentMarkersInput)
				}
				return
			}
			if !result.IsError || client.addIncidentMarkersCalls != 0 {
				t.Fatalf("invalid version_range allowed write: result=%#v calls=%d", result, client.addIncidentMarkersCalls)
			}
			if got := result.Content[0].(mcpg.TextContent).Text; got != "markers[1].version_range must be a string" {
				t.Fatalf("error=%q", got)
			}
		})
	}
}

func TestSecurityIncident_ReviewAndCloseSchema(t *testing.T) {
	server := NewServer(nil, nil)
	for name, fields := range map[string][]string{
		"get_security_incident_creation_approval": {"incident_id"},
		"approve_security_incident_creation":      {"incident_id", "dry_run_scan_id", "confirm"},
		"revoke_security_incident_creation":       {"incident_id", "confirm"},
		"get_security_incident_review_items":      {"incident_id"},
		"close_security_incident_investigation":   {"incident_id", "disposition", "evidence", "confirm"},
	} {
		schema := server.mcp.GetTool(name).Tool.InputSchema
		if len(schema.Properties) != len(fields) {
			t.Fatal(schema)
		}
		for _, field := range fields {
			want := "string"
			if field == "confirm" {
				want = "boolean"
			}
			if !slices.Contains(schema.Required, field) || schema.Properties[field].(map[string]interface{})["type"] != want {
				t.Fatal(schema)
			}
		}
	}
}

type investigationClient struct {
	lynkClient
	calls int
	input api.CloseSecurityIncidentInvestigationInput
}

func (c *investigationClient) CloseSecurityIncidentInvestigation(_ context.Context, input api.CloseSecurityIncidentInvestigationInput) (*api.CloseSecurityIncidentInvestigationResult, error) {
	c.calls++
	c.input = input
	return &api.CloseSecurityIncidentInvestigationResult{Investigation: &api.SecurityIncidentInvestigation{Status: "CLOSED"}}, nil
}

func TestSecurityIncident_CloseRequiresConfirmation(t *testing.T) {
	c := &investigationClient{}
	s := &Server{client: c}
	args := map[string]interface{}{"incident_id": "i", "disposition": "remediated", "evidence": " raw "}
	for _, value := range []interface{}{nil, false, "true", true} {
		if value != nil {
			args["confirm"] = value
		}
		result, err := s.handleCloseSecurityIncidentInvestigation(context.Background(), incidentRequest(args))
		if err != nil || result.IsError != (value != true) || (value != true && c.calls != 0) {
			t.Fatalf("confirm=%v calls=%d result=%v", value, c.calls, result)
		}
	}
	if c.calls != 1 || c.input != (api.CloseSecurityIncidentInvestigationInput{IncidentID: "i", Disposition: "remediated", Evidence: " raw "}) {
		t.Fatal(c)
	}
}

func incidentResponse(t *testing.T, body string) *Server {
	t.Helper()
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, body)
	}))
	t.Cleanup(mock.Close)
	return &Server{client: api.NewClient(mock.URL, "lynk_test_mock", 2*time.Second)}
}

func TestSecurityIncident_ReviewItems(t *testing.T) {
	const events = `[{"action":"ambiguous_identity"},{"action":"conflict"},{"id":"event","action":"alias_redirect_blocked_by_ticket_context","organization_id":"org","created_at":"time","evidence":{"raw":null,"tickets":[
 {"role":"source","provider":"jira","issue_key":"A","issue_url":"a","sbom_id":"s1","finding_id":"f1"},
 {"role":"survivor","provider":"jira","issue_key":"B","issue_url":"b","sbom_id":"s2","finding_id":"f2"},
 {"role":"source","provider":"github","issue_key":"C","issue_url":"c","sbom_id":"s3","finding_id":"f3"}]}}]`
	for _, items := range []string{"[]", events} {
		want := `{"id":"i","findingReviewItems":` + items + `}`
		s := incidentResponse(t, `{"data":{"securityIncident":`+want+`}}`)
		result, err := s.handleGetSecurityIncidentReviewItems(context.Background(), incidentRequest(map[string]interface{}{"incident_id": "i"}))
		if err != nil || result.IsError {
			t.Fatal(result, err)
		}
		var actual, expected interface{}
		if json.Unmarshal([]byte(result.Content[0].(mcpg.TextContent).Text), &actual) != nil || json.Unmarshal([]byte(want), &expected) != nil || !reflect.DeepEqual(actual, expected) {
			t.Fatal(actual)
		}
	}
	for body, message := range map[string]string{`{"data":{"securityIncident":null}}`: "not found", `{"errors":[{"message":"operator denied"}]}`: "operator denied"} {
		result, err := incidentResponse(t, body).handleGetSecurityIncidentReviewItems(context.Background(), incidentRequest(map[string]interface{}{"incident_id": "i"}))
		if err != nil || !result.IsError || !strings.Contains(result.Content[0].(mcpg.TextContent).Text, message) {
			t.Fatal(result, err)
		}
	}
}

func TestSecurityIncident_CloseResponses(t *testing.T) {
	req := incidentRequest(map[string]interface{}{"incident_id": "i", "disposition": "accepted_risk", "evidence": "proof", "confirm": true})
	for _, message := range []string{"Not authorized", "Investigation already closed", "Investigation not applicable", "Disposition and evidence are required", "customer denied"} {
		body := `{"data":{"closeSecurityIncidentInvestigation":{"investigation":null,"errors":["` + message + `","second"]}}}`
		if message == "customer denied" {
			body = `{"errors":[{"message":"customer denied"}]}`
		} else {
			message += "; second"
		}
		result, err := incidentResponse(t, body).handleCloseSecurityIncidentInvestigation(context.Background(), req)
		if err != nil || !result.IsError || !strings.Contains(result.Content[0].(mcpg.TextContent).Text, message) {
			t.Fatal(result, err)
		}
	}
	const closed = `{"status":"CLOSED","closedAt":"time","closedBy":"actor","disposition":"accepted_risk","evidence":"proof"}`
	result, err := incidentResponse(t, `{"data":{"closeSecurityIncidentInvestigation":{"investigation":`+closed+`,"errors":[]}}}`).handleCloseSecurityIncidentInvestigation(context.Background(), req)
	if err != nil || result.IsError {
		t.Fatal(result, err)
	}
	var got json.RawMessage
	if json.Unmarshal([]byte(result.Content[0].(mcpg.TextContent).Text), &got) != nil {
		t.Fatal(result)
	}
	compact, _ := json.Marshal(got)
	if string(compact) != closed {
		t.Fatal(string(compact))
	}
}

func TestSecurityIncident_DetailAndFindingOutput(t *testing.T) {
	req := incidentRequest(map[string]interface{}{"id": "i"})
	for _, status := range []string{"", "NOT_APPLICABLE", "OPEN", "CLOSED"} {
		state := "null"
		if status != "" {
			state = `{"status":"EXPOSED","investigation":{"status":"` + status + `","closedBy":null}}`
		}
		result, err := incidentResponse(t, `{"data":{"securityIncident":{"orgImpactState":`+state+`}}}`).handleGetSecurityIncident(context.Background(), req)
		if err != nil || result.IsError {
			t.Fatal(result, err)
		}
		text := result.Content[0].(mcpg.TextContent).Text
		if status == "" {
			if !strings.Contains(text, `"orgImpactState": null`) {
				t.Fatal(text)
			}
		} else if !strings.Contains(text, `"status": "`+status+`"`) || !strings.Contains(text, `"closedBy": null`) || !strings.Contains(text, "EXPOSED") {
			t.Fatal(text)
		}
	}
	for _, tc := range []struct {
		reason string
		link   string
		links  string
	}{
		{"CREATED", `{"id":"linked"}`, `[{"id":"linked"}]`},
		{"COVERED_BY_EXISTING_FINDING", `{"id":"linked"}`, `[{"id":"linked"}]`},
		{"COVERED_BY_EXISTING_FINDING", "null", `[{"id":"linked-first"},{"id":"linked-second"}]`},
		{"CREATION_DISABLED", "null", "[]"},
		{"EVIDENCE_ONLY", "null", "[]"},
		{"AMBIGUOUS_IDENTITY", "null", "[]"},
	} {
		body := `{"data":{"securityIncident":{"findings":[{"actionableReason":"` + tc.reason + `","actionableFinding":` + tc.link + `,"actionableFindings":` + tc.links + `}]}}}`
		result, err := incidentResponse(t, body).handleGetSecurityIncidentFindings(context.Background(), req)
		if err != nil || result.IsError {
			t.Fatal(result, err)
		}
		var output struct{ Findings []map[string]interface{} }
		if json.Unmarshal([]byte(result.Content[0].(mcpg.TextContent).Text), &output) != nil || len(output.Findings) != 1 {
			t.Fatal(result)
		}
		finding := output.Findings[0]
		value, ok := finding["actionableFinding"]
		encoded, _ := json.Marshal(value)
		encodedList, _ := json.Marshal(finding["actionableFindings"])
		if !ok || string(encoded) != tc.link || string(encodedList) != tc.links || finding["actionableReason"] != tc.reason {
			t.Fatal(finding)
		}
	}
	shared := formatSecurityIncident(&api.SecurityIncident{OrgImpactState: &api.OrganizationSecurityIncidentState{Investigation: &api.SecurityIncidentInvestigation{Status: "OPEN"}}})
	suppressed := formatSecurityIncidentFinding(&api.SecurityIncidentFinding{ActionableReason: "CREATED"})
	raw, _ := json.Marshal([]interface{}{shared, suppressed})
	if strings.Contains(string(raw), "investigation") || strings.Contains(string(raw), "actionable") {
		t.Fatal(string(raw))
	}
}

func TestSecurityIncident_CreationConfirmation(t *testing.T) {
	s := &Server{} // A client call would panic.
	for _, call := range []func(context.Context, mcpg.CallToolRequest) (*mcpg.CallToolResult, error){s.handleApproveSecurityIncidentCreation, s.handleRevokeSecurityIncidentCreation} {
		for _, v := range []interface{}{nil, false, "true"} {
			args := map[string]interface{}{"incident_id": "i", "dry_run_scan_id": "s"}
			if v != nil {
				args["confirm"] = v
			}
			result, err := call(context.Background(), incidentRequest(args))
			if err != nil || !result.IsError || !strings.Contains(result.Content[0].(mcpg.TextContent).Text, "confirm") {
				t.Fatal(result, err)
			}
		}
	}
	for _, args := range []map[string]interface{}{{"confirm": true, "incident_id": "i"}, {"confirm": true, "dry_run_scan_id": "s"}} {
		result, err := s.handleApproveSecurityIncidentCreation(context.Background(), incidentRequest(args))
		if err != nil || !result.IsError {
			t.Fatal(result, err)
		}
	}
}

func TestSecurityIncident_CreationApproval(t *testing.T) {
	const active = `{"approvedAt":"2026-12-15T00:00:00Z","approvedBy":"aaaaaaaa-aaaa-4aaa-aaaa-aaaaaaaaaaaa","reviewerEmail":"ops@example.org","summary":{"findings":0,"organizations":0,"components":0},"ruleRevisionIds":[],"revokedAt":null,"pendingRevisionIds":[]}`
	const revoked = `{"approvedAt":"2026-12-15T00:00:00Z","approvedBy":null,"reviewerEmail":null,"summary":null,"ruleRevisionIds":[],"revokedAt":"2026-12-16T00:00:00Z","pendingRevisionIds":["bbbbbbbb-bbbb-4bbb-bbbb-bbbbbbbbbbbb"]}`
	for _, approval := range []string{"null", active, revoked} {
		want := `{"id":"i","creationApproval":` + approval + `}`
		s := incidentResponse(t, `{"data":{"securityIncident":`+want+`}}`)
		result, err := s.handleGetSecurityIncidentCreationApproval(context.Background(), incidentRequest(map[string]interface{}{"incident_id": "i"}))
		if err != nil || result.IsError {
			t.Fatal(result, err)
		}
		var got, expected interface{}
		if json.Unmarshal([]byte(result.Content[0].(mcpg.TextContent).Text), &got) != nil || json.Unmarshal([]byte(want), &expected) != nil || !reflect.DeepEqual(got, expected) {
			t.Fatal(got)
		}
	}
	for _, tc := range []struct{ field, inputType, approval string }{
		{"approveSecurityIncidentCreation", "ApproveCreationInput", active}, {"revokeSecurityIncidentCreation", "RevokeCreationInput", revoked},
	} {
		args := map[string]interface{}{"incident_id": "i", "confirm": true}
		input := map[string]interface{}{"incidentId": "i"}
		if tc.field == "approveSecurityIncidentCreation" {
			args["dry_run_scan_id"] = "reviewed"
			input["dryRunScanId"] = "reviewed"
		}
		mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var req struct {
				Query     string
				Variables map[string]interface{}
			}
			if json.NewDecoder(r.Body).Decode(&req) != nil || !strings.Contains(req.Query, tc.field+"(input: $input)") || !strings.Contains(req.Query, "$input: "+tc.inputType+"!") || !reflect.DeepEqual(req.Variables, map[string]interface{}{"input": input}) {
				t.Error(req)
			}
			io.WriteString(w, `{"data":{"`+tc.field+`":{"incident":{"id":"i","creationApproval":`+tc.approval+`},"errors":[]}}}`)
		}))
		t.Cleanup(mock.Close)
		s := &Server{client: api.NewClient(mock.URL, "lynk_test_mock", 2*time.Second)}
		call := s.handleApproveSecurityIncidentCreation
		if tc.field == "revokeSecurityIncidentCreation" {
			call = s.handleRevokeSecurityIncidentCreation
		}
		result, err := call(context.Background(), incidentRequest(args))
		if err != nil || result.IsError || !strings.Contains(result.Content[0].(mcpg.TextContent).Text, "approvedAt") {
			t.Fatal(result, err)
		}
	}
}

func TestSecurityIncident_CreationErrors(t *testing.T) {
	req := incidentRequest(map[string]interface{}{"incident_id": "i", "dry_run_scan_id": "s", "confirm": true})
	for _, tc := range []struct{ op, body, message string }{
		{"read", `{"data":{"securityIncident":null}}`, "not found"},
		{"read", `{"errors":[{"message":"operator denied"}]}`, "operator denied"},
		{"approve", `{"errors":[{"message":"permission denied"}]}`, "permission denied"},
		{"approve", `{"data":{"approveSecurityIncidentCreation":{"incident":null,"errors":["Dry run is out of date; run it again"]}}}`, "Dry run is out of date; run it again"},
		{"approve", `{"data":{"approveSecurityIncidentCreation":{"incident":null,"errors":["Dry run not found"]}}}`, "Dry run not found"},
		{"revoke", `{"data":{"revokeSecurityIncidentCreation":{"incident":null,"errors":["Reviewer not found"]}}}`, "Reviewer not found"},
		{"revoke", `{"data":{"revokeSecurityIncidentCreation":{"incident":null,"errors":["Incident not found"]}}}`, "Incident not found"},
	} {
		s := incidentResponse(t, tc.body)
		call := s.handleGetSecurityIncidentCreationApproval
		if tc.op == "approve" {
			call = s.handleApproveSecurityIncidentCreation
		} else if tc.op == "revoke" {
			call = s.handleRevokeSecurityIncidentCreation
		}
		result, err := call(context.Background(), req)
		if err != nil || !result.IsError || !strings.Contains(result.Content[0].(mcpg.TextContent).Text, tc.message) {
			t.Fatal(result, err)
		}
	}
}

func TestSecurityIncident_DryRunScanID(t *testing.T) {
	for _, org := range []string{"", "org"} {
		for _, tc := range []struct {
			status string
			id     interface{}
		}{
			{"no_scan_results", nil}, {"completed", "completed-id"}, {"failed", "failed-id"}, {"pending", "pending-id"},
		} {
			mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var req struct{ Query string }
				if json.NewDecoder(r.Body).Decode(&req) != nil || !strings.Contains(req.Query, "scanId") || strings.Contains(req.Query, "$orgId") != (org != "") {
					t.Error(req)
				}
				scan := map[string]interface{}{"status": tc.status, "scanId": tc.id, "totalOrgsImpacted": 0, "orgResults": []interface{}{}, "inventoryScope": "DIAGNOSTIC", "diagnostic": true}
				if tc.status == "completed" {
					scan["completedAt"] = "2026-12-15T00:00:00Z"
				}
				json.NewEncoder(w).Encode(map[string]interface{}{"data": map[string]interface{}{"securityIncidentDryRunResult": scan}})
			}))
			t.Cleanup(mock.Close)
			s := &Server{client: api.NewClient(mock.URL, "lynk_test_mock", 2*time.Second)}
			result, err := s.handleGetSecurityIncidentDryRunResult(context.Background(), incidentRequest(map[string]interface{}{"incident_id": "i", "org_id": org}))
			if err != nil || result.IsError {
				t.Fatal(result, err)
			}
			var got map[string]interface{}
			if err := json.Unmarshal([]byte(result.Content[0].(mcpg.TextContent).Text), &got); err != nil {
				t.Fatal(err)
			}
			if id, ok := got["scanId"]; !ok || id != tc.id || got["status"] != tc.status || got["totalOrgsImpacted"] != float64(0) {
				t.Fatal(got)
			}
		}
	}
}

func TestSecurityIncident_CreationPayloadPreservesAllErrors(t *testing.T) {
	result, err := formatIncidentCreationResult(&api.IncidentCreationResult{Errors: []string{"first", "second"}}, nil)
	if err != nil || !result.IsError || result.Content[0].(mcpg.TextContent).Text != "first; second" {
		t.Fatal(result, err)
	}
}
