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
	"fmt"
	"strings"

	"github.com/interlynk-io/lynk-mcp/internal/api"
	"github.com/mark3labs/mcp-go/mcp"
)

var vulnerabilityInputFields = map[string]string{
	"security_incident_id": "securityIncidentId", "id": "id", "stable_identifier": "stableIdentifier",
	"identifiers": "identifiers", "title": "title", "source_url": "sourceUrl",
}

var ruleRevisionInputFields = map[string]string{
	"vulnerability_id": "vulnerabilityId", "rule_key": "ruleKey", "evidence": "evidence",
	"confirmation_reference": "confirmationReference", "exposure": "exposure", "confidence": "confidence",
	"conditions": "conditions", "fix_evidence": "fixEvidence", "recommendation_kind": "recommendationKind",
	"recommendation": "recommendation", "supported_match_methods": "supportedMatchMethods",
	"coverage_limits": "coverageLimits", "marker_ids": "markerIds", "add_marker_ids": "addMarkerIds",
}

var publishRevisionInputFields = map[string]string{
	"range_dry_run_reviewed": "rangeDryRunReviewed",
	"revision_id":            "revisionId", "rule_evidence": "ruleEvidence", "marker_relevance": "markerRelevance",
	"match_methods": "matchMethods", "coverage_limits": "coverageLimits",
}

func (s *Server) registerSecurityIncidentVulnerabilityTools() {
	s.mcp.AddTool(mcp.NewToolWithRawSchema("save_security_incident_vulnerability",
		"Create or edit an incident vulnerability. source_url points to the source advisory. Requires operator manage permission and confirm=true. Omit id to create; stable_identifier is immutable. Omitted fields stay unchanged; explicit null clears nullable content. API validation errors are returned in full.",
		incidentWriteToolSchema(vulnerabilityInputFields, []string{"security_incident_id"}),
	), s.handleSaveSecurityIncidentVulnerability)
	s.mcp.AddTool(mcp.NewToolWithRawSchema("save_security_incident_rule_revision",
		"Save an incident vulnerability rule. Requires operator manage permission and confirm=true. A changed save appends a draft; an unchanged save returns the existing revision. Omitted content inherits the latest revision; null clears nullable content and empty arrays clear lists. marker_ids replaces membership; add_marker_ids appends. To withdraw, save marker_ids: [] and supported_match_methods: [], then publish with evidence and coverage limits. First saves require evidence, exposure and confidence. Conditions depending on another installed component return running_on_unsupported and belong in coverage limits. Validation stays in the API.",
		incidentWriteToolSchema(ruleRevisionInputFields, []string{"vulnerability_id", "rule_key"}),
	), s.handleSaveSecurityIncidentRuleRevision)
	s.mcp.AddTool(mcp.NewToolWithRawSchema("publish_security_incident_rule_revision",
		"Review and publish the latest rule draft using revision_id. Requires operator manage permission, an attributable reviewer, confirm=true and four explicit true attestations: rule_evidence, marker_relevance, match_methods and coverage_limits. A new or edited revision linking a broad range also requires a recorded dry-run review and range_dry_run_reviewed=true or returns range_dry_run_review_missing. For a broad range, run preview_security_incident_draft_marker and read its report before passing range_dry_run_reviewed: true. For CPE ranges, only the revision being published counts. Every entry in its nonempty conditions.distros must identify a specific release and the range must be exact or upper-bounded to skip this extra review. An open upper tail is always broad. Debian ranges use the PURL distro qualifier. Review edited broad revisions again. Publication returns the reviewed revision and coverageSummary. API review errors are returned in full. Reviewed withdrawals require evidence and coverage limits and omit the rule from coverage.",
		incidentWriteToolSchema(publishRevisionInputFields, []string{"revision_id", "rule_evidence", "marker_relevance", "match_methods", "coverage_limits"}),
	), s.handlePublishSecurityIncidentRuleRevision)
}

func incidentWriteToolSchema(fields map[string]string, required []string) json.RawMessage {
	properties := map[string]interface{}{"confirm": map[string]interface{}{"type": "boolean", "description": "Must be true to write"}}
	for name := range fields {
		properties[name] = map[string]interface{}{"type": []string{"string", "null"}}
	}
	for _, name := range []string{"identifiers", "supported_match_methods", "marker_ids", "add_marker_ids"} {
		if _, ok := fields[name]; ok {
			properties[name] = map[string]interface{}{"type": []string{"array", "null"}, "items": map[string]interface{}{"type": "string"}}
		}
	}
	for name, description := range map[string]string{
		"exposure":                "vulnerable_code or indirect_dependency",
		"confidence":              "confirmed, likely or investigating",
		"recommendation_kind":     "remediation or investigation when supplying a recommendation",
		"supported_match_methods": "Use purl_range, purl, cpe, cpe_range or their combinations. Publication requires these methods to equal those of the validated markers or returns match_methods_mismatch; use an empty array with marker_ids: [] to withdraw",
		"rule_key":                "1-64 ASCII letters, digits, dots, underscores or hyphens",
	} {
		if property, exists := properties[name].(map[string]interface{}); exists {
			property["description"] = description
		}
	}
	if _, ok := fields["conditions"]; ok {
		properties["conditions"] = map[string]interface{}{"type": []string{"object", "null"}, "properties": map[string]interface{}{
			"distros":                       map[string]interface{}{"type": []string{"array", "null"}, "items": map[string]interface{}{"type": "string"}},
			"architectures":                 map[string]interface{}{"type": []string{"array", "null"}, "items": map[string]interface{}{"type": "string"}},
			"source_package":                map[string]interface{}{"type": []string{"object", "null"}, "properties": map[string]interface{}{"name": map[string]interface{}{"type": "string"}, "version": map[string]interface{}{"type": []string{"string", "null"}}}, "required": []string{"name"}},
			"requires_bundled_relationship": map[string]interface{}{"type": []string{"boolean", "null"}},
		}}
		properties["fix_evidence"] = map[string]interface{}{"type": []string{"array", "null"}, "items": map[string]interface{}{"type": "object", "properties": map[string]interface{}{
			"kind":          map[string]interface{}{"type": "string", "description": "patch, backport or vex_not_affected"},
			"artifact_purl": map[string]interface{}{"type": "string"},
			"digest":        map[string]interface{}{"type": "object", "properties": map[string]interface{}{"alg": map[string]interface{}{"type": "string"}, "value": map[string]interface{}{"type": "string", "description": "Exact scanner digest, case-sensitive"}}, "required": []string{"alg", "value"}},
			"reference":     map[string]interface{}{"type": "string"},
		}, "required": []string{"kind", "artifact_purl", "digest", "reference"}}}
	}
	if _, ok := fields["revision_id"]; ok {
		properties["range_dry_run_reviewed"] = map[string]interface{}{"type": "boolean", "description": "Only pass true after explicit operator review of a broad range linked to this revision. Omission and false are passed separately to the API"}
		for _, name := range []string{"rule_evidence", "marker_relevance", "match_methods", "coverage_limits"} {
			properties[name] = map[string]interface{}{"type": "boolean", "description": "Explicit review attestation; must be true"}
		}
	}
	for _, name := range required {
		if name == "security_incident_id" || name == "vulnerability_id" || name == "rule_key" || name == "revision_id" {
			properties[name].(map[string]interface{})["type"] = "string"
		}
	}
	schema, _ := json.Marshal(map[string]interface{}{"type": "object", "properties": properties, "required": append([]string{"confirm"}, required...)})
	return schema
}

// Copy only supplied keys so Relay can distinguish omission from explicit null.
func mapIncidentToolInput(args map[string]interface{}, fields map[string]string) map[string]interface{} {
	input := make(map[string]interface{})
	for name, target := range fields {
		if value, exists := args[name]; exists {
			input[target] = value
		}
	}
	if conditions, ok := input["conditions"].(map[string]interface{}); ok {
		input["conditions"] = mapIncidentNestedInput(conditions, map[string]string{"source_package": "sourcePackage", "requires_bundled_relationship": "requiresBundledRelationship"})
	}
	if fixes, ok := input["fixEvidence"].([]interface{}); ok {
		mapped := make([]interface{}, len(fixes))
		for i, value := range fixes {
			if fix, ok := value.(map[string]interface{}); ok {
				mapped[i] = mapIncidentNestedInput(fix, map[string]string{"artifact_purl": "artifactPurl"})
			} else {
				mapped[i] = value
			}
		}
		input["fixEvidence"] = mapped
	}
	return input
}

// Preserve unknown nested keys so GraphQL can reject invalid input shapes.
func mapIncidentNestedInput(args map[string]interface{}, fields map[string]string) map[string]interface{} {
	input := make(map[string]interface{}, len(args))
	for name, value := range args {
		target, mapped := fields[name]
		if !mapped {
			target = name
		}
		input[target] = value
	}
	return input
}

func (s *Server) handleSaveSecurityIncidentVulnerability(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	return s.handleSecurityIncidentVulnerabilityWrite(ctx, request, "save_security_incident_vulnerability", vulnerabilityInputFields, []string{"security_incident_id"}, s.client.SaveSecurityIncidentVulnerability)
}

func (s *Server) handleSaveSecurityIncidentRuleRevision(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	return s.handleSecurityIncidentVulnerabilityWrite(ctx, request, "save_security_incident_rule_revision", ruleRevisionInputFields, []string{"vulnerability_id", "rule_key"}, s.client.SaveSecurityIncidentRuleRevision)
}

func (s *Server) handlePublishSecurityIncidentRuleRevision(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	return s.handleSecurityIncidentVulnerabilityWrite(ctx, request, "publish_security_incident_rule_revision", publishRevisionInputFields, []string{"revision_id"}, s.client.PublishSecurityIncidentRuleRevision)
}

func (s *Server) handleSecurityIncidentVulnerabilityWrite(ctx context.Context, request mcp.CallToolRequest, name string, fields map[string]string, required []string, write func(context.Context, map[string]interface{}) (*api.SecurityIncidentVulnerabilityResult, error)) (*mcp.CallToolResult, error) {
	args := toolArguments(request)
	if !confirmed(args) {
		return newToolResultError("Missing required confirmation: confirm must be true for " + name), nil
	}
	for _, field := range required {
		if value, ok := args[field].(string); !ok || value == "" {
			return newToolResultError("Missing required parameter: " + field), nil
		}
	}
	if name == "publish_security_incident_rule_revision" {
		for _, field := range []string{"rule_evidence", "marker_relevance", "match_methods", "coverage_limits"} {
			if value, ok := args[field].(bool); !ok || !value {
				return newToolResultError("Missing required attestation: " + field + " must be true"), nil
			}
		}
	}
	result, err := write(ctx, mapIncidentToolInput(args, fields))
	action := strings.ReplaceAll(name, "_", " ")
	if err != nil {
		return newToolResultError(fmt.Sprintf("Failed to %s: %v", action, err)), nil
	}
	if len(result.Errors) > 0 {
		return newToolResultError(fmt.Sprintf("Failed to %s: %s", action, strings.Join(result.Errors, "; "))), nil
	}
	if name == "save_security_incident_vulnerability" {
		if result.Vulnerability == nil {
			return newToolResultError("Failed to " + action + ": API returned no vulnerability"), nil
		}
		return formatResult(map[string]interface{}{"vulnerability": result.Vulnerability})
	}
	if result.Revision == nil {
		return newToolResultError("Failed to " + action + ": API returned no revision"), nil
	}
	output := map[string]interface{}{"revision": result.Revision}
	if name == "publish_security_incident_rule_revision" {
		output["coverageSummary"] = result.CoverageSummary
	}
	return formatResult(output)
}
