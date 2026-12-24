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
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/interlynk-io/lynk-mcp/internal/api"
	mcpg "github.com/mark3labs/mcp-go/mcp"
)

type matchingClient struct {
	lynkClient
	input                    map[string]interface{}
	result                   *api.SecurityIncidentMatchResult
	run                      map[string]interface{}
	calls                    int
	include                  bool
	report, runID, operation string
	err                      error
}

func (c *matchingClient) RunSecurityIncidentMatchComparison(_ context.Context, input map[string]interface{}) (*api.SecurityIncidentMatchResult, error) {
	c.input = input
	c.calls++
	return c.result, c.err
}
func (c *matchingClient) ApproveSecurityIncidentMatchMethod(_ context.Context, input map[string]interface{}) (*api.SecurityIncidentMatchResult, error) {
	c.input = input
	c.operation = "approve"
	c.calls++
	return c.result, c.err
}
func (c *matchingClient) RevokeSecurityIncidentMatchMethod(_ context.Context, input map[string]interface{}) (*api.SecurityIncidentMatchResult, error) {
	c.input = input
	c.operation = "revoke"
	c.calls++
	return c.result, c.err
}
func (c *matchingClient) GetSecurityIncidentMatchComparison(_ context.Context, run, report string, include bool) (map[string]interface{}, error) {
	c.runID = run
	c.report = report
	c.include = include
	c.calls++
	return c.run, c.err
}
func (c *matchingClient) ListSecurityIncidentMatchComparisons(_ context.Context, input map[string]interface{}) (map[string]interface{}, error) {
	c.input = input
	c.calls++
	return c.run, c.err
}
func (c *matchingClient) GetSecurityIncidentMatchingApprovals(_ context.Context, include bool) ([]map[string]interface{}, error) {
	c.include = include
	c.calls++
	return []map[string]interface{}{{"matchMethod": "PURL", "reviewerEmail": "operator@example.org", "revokedAt": "later"}}, c.err
}

func TestMatchingTools_RegistersSchemasAndGuards(t *testing.T) {
	server := NewServer(nil, nil)
	for _, name := range []string{"run_security_incident_match_comparison", "preview_security_incident_draft_marker", "get_security_incident_match_comparison", "list_security_incident_match_comparisons", "get_security_incident_matching_approvals", "approve_security_incident_match_method", "revoke_security_incident_match_method"} {
		tool := server.mcp.GetTool(name)
		if tool == nil {
			t.Fatal(name)
		}
		var schema map[string]interface{}
		if err := json.Unmarshal(tool.Tool.RawInputSchema, &schema); err != nil {
			t.Fatal(err)
		}
		if strings.HasPrefix(name, "approve_") || strings.HasPrefix(name, "revoke_") {
			method := schema["properties"].(map[string]interface{})["match_method"].(map[string]interface{})
			if !reflect.DeepEqual(method["enum"], []interface{}{"purl", "purl_range", "cpe", "cpe_range"}) {
				t.Fatalf("%s methods=%v", name, method["enum"])
			}
		}
		if !strings.Contains(tool.Tool.Description, "manage permission") {
			t.Fatal(tool.Tool.Description)
		}
		if strings.HasPrefix(name, "run_") || strings.HasPrefix(name, "preview_") || strings.HasPrefix(name, "approve_") || strings.HasPrefix(name, "revoke_") {
			result, err := (&Server{}).handleSecurityIncidentMatching(context.Background(), advisoryRequest(nil), name)
			if err != nil || !result.IsError || !strings.Contains(result.Content[0].(mcpg.TextContent).Text, "confirm must be true") {
				t.Fatalf("%s %#v %v", name, result, err)
			}
			if schema["properties"].(map[string]interface{})["confirm"] == nil {
				t.Fatal(name)
			}
		}
	}
}

func TestRunMatchComparison_MapsListCSVJSONAndOmissions(t *testing.T) {
	rows := []interface{}{map[string]interface{}{"incident_id": "incident", "marker_id": "marker", "component_id": "component", "expected": "matched"}, map[string]interface{}{"incident_id": "incident", "purl": "pkg:deb/x@1", "sbom_id": "sbom", "expected": "not_matched"}}
	encoded, _ := json.Marshal(rows)
	dir := t.TempDir()
	csvPath := filepath.Join(dir, "expectations.csv")
	jsonPath := filepath.Join(dir, "expectations.json")
	if err := os.WriteFile(csvPath, []byte("incident_id,marker_id,purl,component_id,sbom_id,expected\nincident,marker,,component,,matched\nincident,,pkg:deb/x@1,,sbom,not_matched\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(jsonPath, encoded, 0600); err != nil {
		t.Fatal(err)
	}
	wantRows := []interface{}{map[string]interface{}{"incidentId": "incident", "markerId": "marker", "componentId": "component", "expected": "matched"}, map[string]interface{}{"incidentId": "incident", "purl": "pkg:deb/x@1", "sbomId": "sbom", "expected": "not_matched"}}
	for _, value := range []interface{}{nil, rows, csvPath, jsonPath} {
		run := "run"
		status := "pending"
		client := &matchingClient{result: &api.SecurityIncidentMatchResult{RunID: &run, Status: &status, Errors: []string{}}}
		args := map[string]interface{}{"confirm": true, "organization_ids": []interface{}{"org"}}
		want := map[string]interface{}{"organizationIds": []interface{}{"org"}}
		if value != nil {
			args["expectations"] = value
			args["inventory_scope"] = "diagnostic"
			args["incident_ids"] = []interface{}{"incident"}
			args["baseline_date"] = "2026-12-01"
			want["expectations"] = wantRows
			want["inventoryScope"] = "DIAGNOSTIC"
			want["incidentIds"] = []interface{}{"incident"}
			want["baselineDate"] = "2026-12-01"
		}
		result, err := (&Server{client: client}).handleSecurityIncidentMatching(context.Background(), advisoryRequest(args), "run_security_incident_match_comparison")
		if err != nil || result.IsError || !reflect.DeepEqual(client.input, want) {
			t.Fatalf("input=%#v want=%#v result=%#v err=%v", client.input, want, result, err)
		}
		if !strings.Contains(result.Content[0].(mcpg.TextContent).Text, `"run_id": "run"`) {
			t.Fatal(result.Content)
		}
	}
}

func TestDraftPreview_DescriptionNamesComparisonTools(t *testing.T) {
	tool := NewServer(nil, nil).mcp.GetTool("preview_security_incident_draft_marker")
	if tool == nil {
		t.Fatal("draft preview tool is missing")
	}
	for _, want := range []string{"comparison run", "get_security_incident_match_comparison using the returned run_id", "list_security_incident_match_comparisons with kind: draft_preview"} {
		if !strings.Contains(tool.Tool.Description, want) {
			t.Errorf("description is missing %q: %s", want, tool.Tool.Description)
		}
	}
}

func TestDraftPreview_PendingResponseNamesComparisonReader(t *testing.T) {
	runID, status := "preview-run-123", "pending"
	client := &matchingClient{result: &api.SecurityIncidentMatchResult{RunID: &runID, Status: &status}}
	args := map[string]interface{}{"confirm": true, "incident_id": "incident", "organization_ids": []interface{}{"org"}}
	result, err := (&Server{client: client}).handleSecurityIncidentMatching(context.Background(), advisoryRequest(args), "preview_security_incident_draft_marker")
	if err != nil || result.IsError {
		t.Fatalf("result=%#v err=%v", result, err)
	}
	output := toolResultMap(t, result)
	if output["run_id"] != runID || output["status"] != status {
		t.Fatalf("unexpected response: %#v", output)
	}
	const want = `Read the preview with get_security_incident_match_comparison using run_id "preview-run-123".`
	if got := output["scanBehavior"]; got != want {
		t.Errorf("scanBehavior = %v, want %q", got, want)
	}
}

func TestDraftPreview_MapsOnlySuppliedFields(t *testing.T) {
	for _, full := range []bool{false, true} {
		run := "run"
		client := &matchingClient{result: &api.SecurityIncidentMatchResult{RunID: &run}}
		args := map[string]interface{}{"confirm": true, "incident_id": "incident", "organization_ids": []interface{}{"org"}, "purl": " pkg:deb/x "}
		draft := map[string]interface{}{"purl": " pkg:deb/x "}
		if full {
			for key, value := range map[string]interface{}{"cpe": "\\escaped", "version_range": "", "component_name": "x", "component_version": "1"} {
				args[key] = value
			}
			draft["cpe"] = "\\escaped"
			draft["versionRange"] = ""
			draft["componentName"] = "x"
			draft["componentVersion"] = "1"
			args["inventory_scope"] = "entitled"
		}
		result, err := (&Server{client: client}).handleSecurityIncidentMatching(context.Background(), advisoryRequest(args), "preview_security_incident_draft_marker")
		if err != nil || result.IsError || !reflect.DeepEqual(client.input["draftMarker"], draft) || !reflect.DeepEqual(client.input["incidentIds"], []string{"incident"}) {
			t.Fatalf("%#v %#v %v", client.input, result, err)
		}
		text := result.Content[0].(mcpg.TextContent).Text
		if !strings.Contains(text, "Draft preview") || !strings.Contains(text, `"approvable": false`) {
			t.Fatal(text)
		}
	}
}

func TestDraftPreview_PreservesUnlinkedCpeRange(t *testing.T) {
	client := &matchingClient{result: &api.SecurityIncidentMatchResult{}}
	args := map[string]interface{}{
		"confirm": true, "incident_id": "incident", "organization_ids": []interface{}{"org"},
		"cpe": "cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*", "version_range": "vers:intdot/>=3.0.0|<3.0.16",
		"revision_id": "ignored", "marker_id": "ignored", "range_dry_run_reviewed": true,
	}
	result, err := (&Server{client: client}).handleSecurityIncidentMatching(context.Background(), advisoryRequest(args), "preview_security_incident_draft_marker")
	want := map[string]interface{}{
		"organizationIds": []interface{}{"org"}, "incidentIds": []string{"incident"},
		"draftMarker": map[string]interface{}{"cpe": args["cpe"], "versionRange": args["version_range"]},
	}
	if err != nil || result.IsError || !reflect.DeepEqual(client.input, want) {
		t.Fatalf("input=%#v result=%#v err=%v", client.input, result, err)
	}
}

func TestMatchingReads_MapsFiltersContentAndLabels(t *testing.T) {
	for _, include := range []bool{false, true} {
		client := &matchingClient{run: map[string]interface{}{"runId": "run", "kind": "DRAFT_PREVIEW", "diagnostic": true, "unitsTotal": 3, "unitsCompleted": 2, "error": "invalid_cpe", "reports": []interface{}{map[string]interface{}{"incidentId": "incident"}}}}
		args := map[string]interface{}{"run_id": "run"}
		if include {
			args["include_report_content"] = true
			args["report_incident_id"] = "incident"
		}
		result, err := (&Server{client: client}).handleSecurityIncidentMatching(context.Background(), advisoryRequest(args), "get_security_incident_match_comparison")
		if err != nil || result.IsError || client.include != include || client.runID != "run" {
			t.Fatalf("%#v %v", result, err)
		}
		text := result.Content[0].(mcpg.TextContent).Text
		for _, want := range []string{"Draft preview", "Diagnostic scope", "invalid_cpe"} {
			if !strings.Contains(text, want) {
				t.Fatal(text)
			}
		}
	}
	for _, args := range []map[string]interface{}{{}, {"kind": "draft_preview", "incident_id": "incident", "limit": float64(10), "after": "cursor"}} {
		client := &matchingClient{run: map[string]interface{}{"nodes": []interface{}{map[string]interface{}{"kind": "DRAFT_PREVIEW", "diagnostic": true}}}}
		result, err := (&Server{client: client}).handleSecurityIncidentMatching(context.Background(), advisoryRequest(args), "list_security_incident_match_comparisons")
		if err != nil || result.IsError {
			t.Fatal(err)
		}
		want := map[string]interface{}{}
		if len(args) > 0 {
			want = map[string]interface{}{"kind": "DRAFT_PREVIEW", "incidentId": "incident", "first": float64(10), "after": "cursor"}
		}
		if !reflect.DeepEqual(client.input, want) {
			t.Fatal(client.input)
		}
	}
	for _, include := range []bool{false, true} {
		client := &matchingClient{}
		result, err := (&Server{client: client}).handleSecurityIncidentMatching(context.Background(), advisoryRequest(map[string]interface{}{"include_revoked": include}), "get_security_incident_matching_approvals")
		if err != nil || result.IsError || client.include != include || !strings.Contains(result.Content[0].(mcpg.TextContent).Text, "operator@example.org") {
			t.Fatalf("%#v %v", result, err)
		}
	}
}

func TestGetMatchComparison_PreservesCpeRangeReport(t *testing.T) {
	sample := []interface{}{
		map[string]interface{}{"marker_id": "draft", "component_id": "a", "method": "cpe_range", "proposed": "unevaluable", "reason": "broad_range_unreviewed", "history": nil},
		map[string]interface{}{"marker_id": "saved", "component_id": "b", "method": "cpe_range", "proposed": "matched", "reason": "identity_matched"},
		map[string]interface{}{"marker_id": "saved", "component_id": "c", "method": "cpe_range", "proposed": "excluded", "reason": "version_outside_range", "history": "retired"},
	}
	var report strings.Builder
	encoder := json.NewEncoder(&report)
	for _, row := range sample {
		if err := encoder.Encode(row); err != nil {
			t.Fatal(err)
		}
	}
	summary := map[string]interface{}{"reasons": map[string]interface{}{"broad_range_unreviewed": float64(1), "identity_matched": float64(1), "version_outside_range": float64(1)}}
	reports := []interface{}{map[string]interface{}{"incidentId": "incident", "download": map[string]interface{}{"ready": true, "content": report.String()}}}
	client := &matchingClient{run: map[string]interface{}{"kind": "DRAFT_PREVIEW", "sample": sample, "summary": summary, "reports": reports}}
	args := map[string]interface{}{"run_id": "run", "report_incident_id": "incident", "include_report_content": true}
	result, err := (&Server{client: client}).handleSecurityIncidentMatching(context.Background(), advisoryRequest(args), "get_security_incident_match_comparison")
	if err != nil || result.IsError {
		t.Fatalf("result=%#v err=%v", result, err)
	}
	got := toolResultMap(t, result)
	if !reflect.DeepEqual(got["sample"], sample) || !reflect.DeepEqual(got["summary"], summary) || !reflect.DeepEqual(got["reports"], reports) || got["approvable"] != false {
		t.Fatalf("report=%#v", got)
	}
}

func TestMatchingApprovals_MapsMethodsAndEveryError(t *testing.T) {
	for _, name := range []string{"approve_security_incident_match_method", "revoke_security_incident_match_method"} {
		for _, method := range []string{"purl", "purl_range", "cpe", "cpe_range"} {
			for _, code := range []string{"", "comparison_is_draft_preview", "comparison_not_completed", "comparison_scope_diagnostic", "comparison_incident_subset", "method_not_compared", "expectations_missing", "history_not_preserved", "catalog_changed", "lookup_index_missing", "already_approved", "reviewer_missing", "not_approved", "variant_markers_active", "unknown_future_error"} {
				client := &matchingClient{result: &api.SecurityIncidentMatchResult{Approval: map[string]interface{}{"matchMethod": strings.ToUpper(method), "runId": "run"}}}
				args := map[string]interface{}{"confirm": true, "match_method": method}
				want := map[string]interface{}{"matchMethod": strings.ToUpper(method)}
				if strings.HasPrefix(name, "approve_") {
					args["run_id"] = "run"
					want["runId"] = "run"
				}
				if code != "" {
					client.result.Errors = []string{code, "full second error"}
				}
				if code == "variant_markers_active" {
					client.result.VariantMarkers = []map[string]interface{}{{"id": "variant", "purl": "pkg:deb/x@1"}}
				}
				result, err := (&Server{client: client}).handleSecurityIncidentMatching(context.Background(), advisoryRequest(args), name)
				if err != nil || result.IsError != (code != "") || !reflect.DeepEqual(client.input, want) {
					t.Fatalf("%s %s input=%#v result=%#v err=%v", name, code, client.input, result, err)
				}
				text := result.Content[0].(mcpg.TextContent).Text
				if code != "" && (!strings.Contains(text, code) || !strings.Contains(text, "full second error")) {
					t.Fatal(text)
				}
				if code == "variant_markers_active" && (!strings.Contains(text, "variantMarkers") || !strings.Contains(text, "pkg:deb/x@1")) {
					t.Fatal(text)
				}
			}
		}
	}
}

func TestMatchingTools_RejectsBadFilesMissingInputsAndPropagatesErrors(t *testing.T) {
	for _, tt := range []struct {
		name string
		args map[string]interface{}
	}{
		{"get_security_incident_match_comparison", map[string]interface{}{"run_id": "run", "include_report_content": true}},
		{"approve_security_incident_match_method", map[string]interface{}{"confirm": true, "match_method": "purl"}},
		{"preview_security_incident_draft_marker", map[string]interface{}{"confirm": true, "incident_id": "incident"}},
		{"run_security_incident_match_comparison", map[string]interface{}{"confirm": true, "organization_ids": []interface{}{"org"}, "expectations": "/does/not/exist.json"}},
	} {
		client := &matchingClient{}
		result, err := (&Server{client: client}).handleSecurityIncidentMatching(context.Background(), advisoryRequest(tt.args), tt.name)
		if err != nil || !result.IsError || client.calls != 0 {
			t.Fatalf("%#v %v calls=%d", result, err, client.calls)
		}
	}
	for _, name := range []string{"run_security_incident_match_comparison", "preview_security_incident_draft_marker", "get_security_incident_match_comparison", "list_security_incident_match_comparisons", "get_security_incident_matching_approvals", "approve_security_incident_match_method", "revoke_security_incident_match_method"} {
		client := &matchingClient{err: errors.New("GraphQL: permission denied")}
		result, err := (&Server{client: client}).handleSecurityIncidentMatching(context.Background(), advisoryRequest(map[string]interface{}{"confirm": true, "run_id": "run", "incident_id": "incident", "organization_ids": []interface{}{"org"}, "match_method": "cpe_range"}), name)
		if err != nil || !result.IsError || !strings.Contains(result.Content[0].(mcpg.TextContent).Text, "GraphQL: permission denied") {
			t.Fatalf("%s %#v %v", name, result, err)
		}
	}
}

func TestMatchingExpectations_RejectsMalformedAndOversizedFiles(t *testing.T) {
	dir := t.TempDir()
	for _, tt := range []struct{ name, content string }{{"bad.csv", "a,b\nx\n"}, {"bad.json", "{}"}, {"extra.json", "[] []"}, {"broken.json", "["}, {"file.txt", "[]"}} {
		path := filepath.Join(dir, tt.name)
		if err := os.WriteFile(path, []byte(tt.content), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := matchingExpectations(path); err == nil {
			t.Fatal(tt.name)
		}
	}
	if _, err := matchingExpectations(make([]interface{}, 5001)); err == nil {
		t.Fatal("accepted >5000 rows")
	}
	if rows, err := matchingExpectations(make([]interface{}, 5000)); err != nil || len(rows) != 5000 {
		t.Fatalf("%d %v", len(rows), err)
	}
	for _, extension := range []string{"csv", "json"} {
		content := "incident_id,marker_id,component_id,expected\n" + strings.Repeat("incident,marker,component,matched\n", 5001)
		if extension == "json" {
			encoded, err := json.Marshal(make([]interface{}, 5001))
			if err != nil {
				t.Fatal(err)
			}
			content = string(encoded)
		}
		path := filepath.Join(dir, "oversized."+extension)
		if err := os.WriteFile(path, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := matchingExpectations(path); err == nil {
			t.Fatal("accepted oversized " + extension)
		}
	}
}

func TestRunMatchComparison_PreservesAPIErrorsAndUnknownExpectationKeys(t *testing.T) {
	for _, name := range []string{"run_security_incident_match_comparison", "preview_security_incident_draft_marker"} {
		client := &matchingClient{result: &api.SecurityIncidentMatchResult{Errors: []string{"invalid_organizations", "invalid_expectations: full detail"}}}
		args := map[string]interface{}{"confirm": true, "incident_id": "incident", "organization_ids": []interface{}{"org"}}
		if name == "run_security_incident_match_comparison" {
			args["expectations"] = []interface{}{map[string]interface{}{"unknown": "preserved"}}
		}
		result, err := (&Server{client: client}).handleSecurityIncidentMatching(context.Background(), advisoryRequest(args), name)
		if err != nil || !result.IsError || result.Content[0].(mcpg.TextContent).Text != "invalid_organizations; invalid_expectations: full detail" {
			t.Fatalf("%#v %v", result, err)
		}
		if name == "run_security_incident_match_comparison" && client.input["expectations"].([]interface{})[0].(map[string]interface{})["unknown"] != "preserved" {
			t.Fatal(client.input)
		}
	}
}

func TestDryRunResult_LabelsDiagnosticScope(t *testing.T) {
	output := formatSecurityIncidentDryRunResult(&api.SecurityIncidentDryRunResult{InventoryScope: "DIAGNOSTIC", Diagnostic: true})
	if output["inventoryScope"] != "DIAGNOSTIC" || output["diagnostic"] != true || output["scopeLabel"] != "Diagnostic scope" {
		t.Fatal(output)
	}
}

func TestMatchingApprovals_IgnoresUnadvertisedArguments(t *testing.T) {
	for _, name := range []string{"approve_security_incident_match_method", "revoke_security_incident_match_method"} {
		t.Run(name, func(t *testing.T) {
			client := &matchingClient{result: &api.SecurityIncidentMatchResult{}}
			args := map[string]interface{}{
				"confirm": true, "match_method": "purl", "run_id": "run",
				"organization_ids": []interface{}{"org"}, "inventory_scope": "diagnostic",
				"incident_ids": []interface{}{"incident"}, "expectations": []interface{}{},
				"baseline_date": "2026-12-01", "reviewer": "ignored",
			}
			result, err := (&Server{client: client}).handleSecurityIncidentMatching(context.Background(), advisoryRequest(args), name)
			want := map[string]interface{}{"matchMethod": "PURL"}
			if name == "approve_security_incident_match_method" {
				want["runId"] = "run"
			}
			if err != nil || result.IsError || !reflect.DeepEqual(client.input, want) {
				t.Fatalf("input=%#v want=%#v result=%#v err=%v", client.input, want, result, err)
			}
		})
	}
}

func TestDraftPreview_IgnoresUnadvertisedArguments(t *testing.T) {
	client := &matchingClient{result: &api.SecurityIncidentMatchResult{}}
	args := map[string]interface{}{
		"confirm": true, "incident_id": "incident", "organization_ids": []interface{}{"org"},
		"inventory_scope": "diagnostic", "purl": "pkg:deb/x", "version_range": "vers:deb/<2",
		"expectations": "/does/not/exist.json", "baseline_date": "2026-12-01",
		"incident_ids": []interface{}{"other"}, "match_method": "cpe", "run_id": "ignored",
	}
	result, err := (&Server{client: client}).handleSecurityIncidentMatching(context.Background(), advisoryRequest(args), "preview_security_incident_draft_marker")
	want := map[string]interface{}{
		"organizationIds": []interface{}{"org"}, "inventoryScope": "DIAGNOSTIC", "incidentIds": []string{"incident"},
		"draftMarker": map[string]interface{}{"purl": "pkg:deb/x", "versionRange": "vers:deb/<2"},
	}
	if err != nil || result.IsError || !reflect.DeepEqual(client.input, want) {
		t.Fatalf("input=%#v want=%#v result=%#v err=%v", client.input, want, result, err)
	}
}

func TestRunMatchComparison_MapsBOMCSVHeader(t *testing.T) {
	for _, header := range []string{"incident_id", `"incident_id"`} {
		t.Run(header, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "expectations.csv")
			content := "\xef\xbb\xbf" + header + ",marker_id,component_id,expected\nincident,marker,component,matched\n"
			if err := os.WriteFile(path, []byte(content), 0600); err != nil {
				t.Fatal(err)
			}
			client := &matchingClient{result: &api.SecurityIncidentMatchResult{}}
			args := map[string]interface{}{"confirm": true, "organization_ids": []interface{}{"org"}, "expectations": path}
			result, err := (&Server{client: client}).handleSecurityIncidentMatching(context.Background(), advisoryRequest(args), "run_security_incident_match_comparison")
			want := map[string]interface{}{"organizationIds": []interface{}{"org"}, "expectations": []interface{}{map[string]interface{}{
				"incidentId": "incident", "markerId": "marker", "componentId": "component", "expected": "matched",
			}}}
			if err != nil || result.IsError || !reflect.DeepEqual(client.input, want) {
				t.Fatalf("input=%#v want=%#v result=%#v err=%v", client.input, want, result, err)
			}
		})
	}
}
