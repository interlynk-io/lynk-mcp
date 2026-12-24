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
	"bufio"
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/mark3labs/mcp-go/mcp"
)

func (s *Server) registerSecurityIncidentMatchingTools() {
	for _, spec := range []struct {
		name, description string
		fields            map[string]interface{}
		required          []string
		write             bool
	}{
		{"run_security_incident_match_comparison", "Compare proposed and legacy matching for saved markers on active or resolved incidents under published rules. A comparison does not authorize finding creation. Diagnostic and incident-subset runs cannot back approval; approval needs at least one expectation. expectations accepts a list or local CSV/JSON path, at most 5,000 rows. Validation and evaluation stay in lynk-api.", map[string]interface{}{
			"organization_ids": map[string]interface{}{"type": "array", "items": map[string]interface{}{"type": "string"}, "minItems": 1, "maxItems": 20},
			"inventory_scope":  map[string]interface{}{"type": "string", "enum": []string{"entitled", "diagnostic"}, "default": "entitled"},
			"incident_ids":     map[string]interface{}{"type": "array", "items": map[string]interface{}{"type": "string"}},
			"baseline_date":    map[string]interface{}{"type": "string"},
			"expectations": map[string]interface{}{"oneOf": []interface{}{map[string]interface{}{"type": "string", "description": "Local CSV or JSON file path"}, map[string]interface{}{"type": "array", "maxItems": 5000, "items": map[string]interface{}{"type": "object", "properties": map[string]interface{}{
				"incident_id": map[string]interface{}{"type": "string"}, "marker_id": map[string]interface{}{"type": "string"}, "purl": map[string]interface{}{"type": "string"}, "component_id": map[string]interface{}{"type": "string"}, "sbom_id": map[string]interface{}{"type": "string"}, "expected": map[string]interface{}{"type": "string", "enum": []string{"matched", "not_matched"}},
			}, "required": []string{"incident_id", "expected"}, "description": "Exactly one of marker_id/purl and exactly one of component_id/sbom_id"}}}},
		}, []string{"organization_ids"}, true},
		{"preview_security_incident_draft_marker", "Preview unsaved marker fields for any incident status in a comparison run. Read the run and its report with get_security_incident_match_comparison using the returned run_id. Find draft previews in list_security_incident_match_comparisons with kind: draft_preview. Saves no marker; results are Draft preview and never approvable. Invalid drafts fail the run with authoring codes in error. For CPE ranges use wildcard version * with an intdot version_range. Drafts have no marker or revision ID. Related candidates can return unevaluable with broad_range_unreviewed. Read the report before attesting a broad range, then publish the linked revision and compare the saved marker.", map[string]interface{}{
			"incident_id": map[string]interface{}{"type": "string"}, "organization_ids": map[string]interface{}{"type": "array", "items": map[string]interface{}{"type": "string"}, "minItems": 1, "maxItems": 20}, "inventory_scope": map[string]interface{}{"type": "string", "enum": []string{"entitled", "diagnostic"}, "default": "entitled"},
			"purl": map[string]interface{}{"type": "string"}, "cpe": map[string]interface{}{"type": "string"}, "version_range": map[string]interface{}{"type": "string"}, "component_name": map[string]interface{}{"type": "string"}, "component_version": map[string]interface{}{"type": "string"},
		}, []string{"incident_id", "organization_ids"}, true},
		{"get_security_incident_match_comparison", "Read status, progress, scope, catalog, baseline, summary, capped sample and report readiness. Report content defaults off: supply report_incident_id AND include_report_content=true to return only that incident's NDJSON. Only the selected incident report is read for this explicit download.", map[string]interface{}{"run_id": map[string]interface{}{"type": "string"}, "report_incident_id": map[string]interface{}{"type": "string"}, "include_report_content": map[string]interface{}{"type": "boolean", "default": false}}, []string{"run_id"}, false},
		{"list_security_incident_match_comparisons", "List recent comparison or draft_preview runs. Never selects report content.", map[string]interface{}{"kind": map[string]interface{}{"type": "string", "enum": []string{"comparison", "draft_preview"}}, "incident_id": map[string]interface{}{"type": "string"}, "limit": map[string]interface{}{"type": "integer", "default": 25}, "after": map[string]interface{}{"type": "string"}}, nil, false},
		{"get_security_incident_matching_approvals", "Read method approvals, reviewer email, run, dates and catalog digest. Name/version has no approval and stays legacy.", map[string]interface{}{"include_revoked": map[string]interface{}{"type": "boolean", "default": false}}, nil, false},
		{"approve_security_incident_match_method", "Record approval as the authenticated user. cpe_range requires its own approval even when cpe is approved. Requires a completed entitled comparison of the full catalog with reviewed expectations and preserved history. Approving a match method switches live matching for that method and queues rescans.", map[string]interface{}{"match_method": map[string]interface{}{"type": "string", "enum": []string{"purl", "purl_range", "cpe", "cpe_range"}}, "run_id": map[string]interface{}{"type": "string"}}, []string{"match_method", "run_id"}, true},
		{"revoke_security_incident_match_method", "Revoke only the selected method as the authenticated user. cpe_range and cpe are independent. variant_markers_active returns variantMarkers which must be withdrawn first.", map[string]interface{}{"match_method": map[string]interface{}{"type": "string", "enum": []string{"purl", "purl_range", "cpe", "cpe_range"}}}, []string{"match_method"}, true},
	} {
		description := spec.description + " Requires Security Incident manage permission."
		required := append([]string{}, spec.required...)
		if spec.write {
			spec.fields["confirm"] = map[string]interface{}{"type": "boolean", "description": "Must be true to write"}
			required = append(required, "confirm")
			description += " Requires confirm=true."
		}
		schema, _ := json.Marshal(map[string]interface{}{"type": "object", "properties": spec.fields, "required": required})
		name := spec.name
		s.mcp.AddTool(mcp.NewToolWithRawSchema(name, description, schema), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return s.handleSecurityIncidentMatching(ctx, req, name)
		})
	}
}

var matchingErrorExplanations = map[string]string{
	"comparison_is_draft_preview": "Draft previews cannot be approved.", "comparison_not_completed": "The run has not finished.", "comparison_scope_diagnostic": "Diagnostic runs cannot be approved.", "comparison_incident_subset": "Incident-subset runs cannot be approved.", "method_not_compared": "This run has no markers of this method.", "expectations_missing": "Upload reviewed expectations and run again.", "history_not_preserved": "Equivalent moves would reset finding history.", "catalog_changed": "The catalog changed; run a new comparison.", "lookup_index_missing": "The method lookup index is missing or not ready and valid.", "already_approved": "This method is already approved.", "reviewer_missing": "No user could be recorded as reviewer.", "not_approved": "This method has no active approval.", "variant_markers_active": "Withdraw the returned variantMarkers before revoking.",
}

func (s *Server) handleSecurityIncidentMatching(ctx context.Context, request mcp.CallToolRequest, name string) (*mcp.CallToolResult, error) {
	args := toolArguments(request)
	write := name == "run_security_incident_match_comparison" || name == "preview_security_incident_draft_marker" || name == "approve_security_incident_match_method" || name == "revoke_security_incident_match_method"
	if write && !confirmed(args) {
		return newToolResultError("Missing required confirmation: confirm must be true for " + name), nil
	}
	var required []string
	switch name {
	case "preview_security_incident_draft_marker":
		required = []string{"incident_id"}
	case "get_security_incident_match_comparison":
		required = []string{"run_id"}
	case "approve_security_incident_match_method":
		required = []string{"match_method", "run_id"}
	case "revoke_security_incident_match_method":
		required = []string{"match_method"}
	}
	for _, key := range required {
		if value, ok := args[key].(string); !ok || value == "" {
			return newToolResultError("Missing required parameter: " + key), nil
		}
	}
	if name == "get_security_incident_match_comparison" {
		include, _ := args["include_report_content"].(bool)
		report, _ := args["report_incident_id"].(string)
		if include && report == "" {
			return newToolResultError("report_incident_id is required with include_report_content=true"), nil
		}
		run, err := s.client.GetSecurityIncidentMatchComparison(ctx, args["run_id"].(string), report, include)
		if err != nil {
			return newToolResultError(fmt.Sprintf("Failed to read comparison: %v", err)), nil
		}
		if run == nil {
			return newToolResultError("Comparison not found"), nil
		}
		labelMatchingRun(run)
		return formatResult(run)
	}
	if name == "list_security_incident_match_comparisons" {
		input := mapAdvisoryToolInput(args, map[string]string{"kind": "kind", "incident_id": "incidentId", "limit": "first", "after": "after"})
		if kind, ok := input["kind"].(string); ok {
			input["kind"] = strings.ToUpper(kind)
		}
		result, err := s.client.ListSecurityIncidentMatchComparisons(ctx, input)
		if err != nil {
			return newToolResultError(fmt.Sprintf("Failed to list comparisons: %v", err)), nil
		}
		if nodes, ok := result["nodes"].([]interface{}); ok {
			for _, value := range nodes {
				if run, ok := value.(map[string]interface{}); ok {
					labelMatchingRun(run)
				}
			}
		}
		return formatResult(result)
	}
	if name == "get_security_incident_matching_approvals" {
		include, _ := args["include_revoked"].(bool)
		result, err := s.client.GetSecurityIncidentMatchingApprovals(ctx, include)
		if err != nil {
			return newToolResultError(fmt.Sprintf("Failed to read approvals: %v", err)), nil
		}
		return formatResult(map[string]interface{}{"approvals": result, "nameVersion": "Legacy, unchanged"})
	}
	fields := map[string]string{"organization_ids": "organizationIds", "inventory_scope": "inventoryScope", "incident_ids": "incidentIds", "expectations": "expectations", "baseline_date": "baselineDate"}
	switch name {
	case "preview_security_incident_draft_marker":
		fields = map[string]string{"organization_ids": "organizationIds", "inventory_scope": "inventoryScope"}
	case "approve_security_incident_match_method":
		fields = map[string]string{"match_method": "matchMethod", "run_id": "runId"}
	case "revoke_security_incident_match_method":
		fields = map[string]string{"match_method": "matchMethod"}
	}
	input := mapAdvisoryToolInput(args, fields)
	for _, key := range []string{"inventoryScope", "matchMethod"} {
		if value, ok := input[key].(string); ok {
			input[key] = strings.ToUpper(value)
		}
	}
	if name == "run_security_incident_match_comparison" || name == "preview_security_incident_draft_marker" {
		if _, ok := args["organization_ids"]; !ok {
			return newToolResultError("Missing required parameter: organization_ids"), nil
		}
		if name == "preview_security_incident_draft_marker" {
			input["incidentIds"] = []string{args["incident_id"].(string)}
			input["draftMarker"] = mapAdvisoryToolInput(args, map[string]string{"purl": "purl", "cpe": "cpe", "version_range": "versionRange", "component_name": "componentName", "component_version": "componentVersion"})
		}
		if value, exists := input["expectations"]; exists {
			rows, err := matchingExpectations(value)
			if err != nil {
				return newToolResultError(err.Error()), nil
			}
			input["expectations"] = rows
		}
		result, err := s.client.RunSecurityIncidentMatchComparison(ctx, input)
		if err != nil {
			return newToolResultError(fmt.Sprintf("Failed to run comparison: %v", err)), nil
		}
		if len(result.Errors) > 0 {
			return newToolResultError(strings.Join(result.Errors, "; ")), nil
		}
		output := map[string]interface{}{"run_id": result.RunID, "status": result.Status, "errors": result.Errors}
		if name == "preview_security_incident_draft_marker" {
			output["label"] = "Draft preview"
			output["approvable"] = false
			if result.RunID != nil {
				output["scanBehavior"] = fmt.Sprintf("Read the preview with get_security_incident_match_comparison using run_id %q.", *result.RunID)
			}
		}
		return formatResult(output)
	}
	operation := s.client.ApproveSecurityIncidentMatchMethod
	if name == "revoke_security_incident_match_method" {
		operation = s.client.RevokeSecurityIncidentMatchMethod
	}
	result, err := operation(ctx, input)
	if err != nil {
		return newToolResultError(fmt.Sprintf("Failed to change approval: %v", err)), nil
	}
	if len(result.Errors) > 0 {
		messages := make([]string, len(result.Errors))
		for i, code := range result.Errors {
			messages[i] = code
			if explanation := matchingErrorExplanations[code]; explanation != "" {
				messages[i] += ": " + explanation
			}
		}
		message := strings.Join(messages, "; ")
		if len(result.VariantMarkers) > 0 {
			encoded, _ := json.Marshal(result.VariantMarkers)
			message += "; variantMarkers: " + string(encoded)
		}
		return newToolResultError(message), nil
	}
	return formatResult(map[string]interface{}{"approval": result.Approval, "errors": result.Errors, "variantMarkers": result.VariantMarkers})
}

func labelMatchingRun(run map[string]interface{}) {
	labels := []string{}
	if run["diagnostic"] == true || run["inventoryScope"] == "DIAGNOSTIC" {
		labels = append(labels, "Diagnostic scope")
	}
	if run["kind"] == "DRAFT_PREVIEW" {
		labels = append(labels, "Draft preview")
		run["approvable"] = false
	}
	run["labels"] = labels
}

func matchingExpectations(value interface{}) ([]interface{}, error) {
	if path, ok := value.(string); ok {
		file, err := os.Open(path)
		if err != nil {
			return nil, fmt.Errorf("Read expectations: %w", err)
		}
		defer file.Close()
		switch strings.ToLower(filepath.Ext(path)) {
		case ".json":
			decoder := json.NewDecoder(file)
			if err := decoder.Decode(&value); err != nil {
				return nil, fmt.Errorf("Read expectations JSON: %w", err)
			}
			var extra interface{}
			if err := decoder.Decode(&extra); err != io.EOF {
				return nil, fmt.Errorf("Expectations JSON must contain one list")
			}
		case ".csv":
			buffer := bufio.NewReader(file)
			if prefix, _ := buffer.Peek(3); string(prefix) == "\xef\xbb\xbf" {
				_, _ = buffer.Discard(3)
			}
			reader := csv.NewReader(buffer)
			headers, err := reader.Read()
			if err != nil {
				return nil, fmt.Errorf("Read expectations CSV header: %w", err)
			}
			rows := []interface{}{}
			for {
				record, err := reader.Read()
				if err == io.EOF {
					break
				}
				if err != nil {
					return nil, fmt.Errorf("Read expectations CSV: %w", err)
				}
				row := map[string]interface{}{}
				for i, key := range headers {
					if record[i] != "" {
						row[key] = record[i]
					}
				}
				rows = append(rows, row)
				if len(rows) > 5000 {
					return nil, fmt.Errorf("Expectations exceeds 5,000 rows")
				}
			}
			value = rows
		default:
			return nil, fmt.Errorf("Expectations file must be CSV or JSON")
		}
	}
	rows, ok := value.([]interface{})
	if !ok {
		return nil, fmt.Errorf("Expectations must be a list or CSV/JSON file path")
	}
	if len(rows) > 5000 {
		return nil, fmt.Errorf("Expectations exceeds 5,000 rows")
	}
	mapped := make([]interface{}, len(rows))
	for i, row := range rows {
		if object, ok := row.(map[string]interface{}); ok {
			mapped[i] = mapAdvisoryNestedInput(object, map[string]string{"incident_id": "incidentId", "marker_id": "markerId", "component_id": "componentId", "sbom_id": "sbomId"})
		} else {
			mapped[i] = row
		}
	}
	return mapped, nil
}
