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
	"reflect"
	"strings"
	"testing"

	"github.com/interlynk-io/lynk-mcp/internal/api"
	mcpg "github.com/mark3labs/mcp-go/mcp"
	"go.uber.org/zap"
)

func TestSecurityIncidentVulnerabilityTools_RegistersInputSchemas(t *testing.T) {
	server := NewServer(nil, zap.NewNop())
	for _, tt := range []struct {
		name     string
		fields   []string
		required []interface{}
	}{
		{"save_security_incident_vulnerability", []string{"id", "security_incident_id", "stable_identifier", "identifiers", "title", "source_url"}, []interface{}{"confirm", "security_incident_id"}},
		{"save_security_incident_rule_revision", []string{"vulnerability_id", "rule_key", "evidence", "confirmation_reference", "exposure", "confidence", "conditions", "fix_evidence", "recommendation_kind", "recommendation", "supported_match_methods", "coverage_limits", "marker_ids", "add_marker_ids"}, []interface{}{"confirm", "vulnerability_id", "rule_key"}},
		{"publish_security_incident_rule_revision", []string{"revision_id", "rule_evidence", "marker_relevance", "match_methods", "coverage_limits"}, []interface{}{"confirm", "revision_id", "rule_evidence", "marker_relevance", "match_methods", "coverage_limits"}},
	} {
		tool := server.mcp.GetTool(tt.name)
		if tool == nil {
			t.Fatalf("missing tool %s", tt.name)
		}
		encoded, err := json.Marshal(tool.Tool)
		if err != nil {
			t.Fatal(err)
		}
		var definition map[string]interface{}
		if err := json.Unmarshal(encoded, &definition); err != nil {
			t.Fatal(err)
		}
		schema := definition["inputSchema"].(map[string]interface{})
		if !reflect.DeepEqual(schema["required"], tt.required) {
			t.Errorf("%s required = %#v", tt.name, schema["required"])
		}
		properties := schema["properties"].(map[string]interface{})
		for _, field := range tt.fields {
			if _, exists := properties[field]; !exists {
				t.Errorf("%s omits %s", tt.name, field)
			}
		}
		if tt.name == "save_security_incident_rule_revision" {
			for _, field := range []string{"conditions", "fix_evidence", "recommendation"} {
				types := properties[field].(map[string]interface{})["type"].([]interface{})
				if types[1] != "null" {
					t.Errorf("%s does not accept explicit null", field)
				}
			}
			conditions := properties["conditions"].(map[string]interface{})["properties"].(map[string]interface{})
			for _, field := range []string{"distros", "architectures", "source_package", "requires_bundled_relationship"} {
				if _, exists := conditions[field]; !exists {
					t.Errorf("missing condition %s", field)
				}
			}
			fix := properties["fix_evidence"].(map[string]interface{})["items"].(map[string]interface{})["properties"].(map[string]interface{})
			for _, field := range []string{"kind", "artifact_purl", "digest", "reference"} {
				if _, exists := fix[field]; !exists {
					t.Errorf("missing fix field %s", field)
				}
			}
		}
	}
	markerTool := server.mcp.GetTool("add_security_incident_markers")
	markerSchema := markerTool.Tool.InputSchema.Properties["markers"].(map[string]interface{})["items"].(map[string]interface{})["properties"].(map[string]interface{})
	if markerSchema["artifact_identifier"] == nil || markerSchema["rule_refs"] == nil {
		t.Fatal("marker linkage schema missing")
	}
}

type incidentVulnerabilityClient struct {
	lynkClient
	input     map[string]interface{}
	operation string
	calls     int
	result    *api.SecurityIncidentVulnerabilityResult
	err       error
	incident  *api.SecurityIncident
}

func (c *incidentVulnerabilityClient) SaveSecurityIncidentVulnerability(_ context.Context, input map[string]interface{}) (*api.SecurityIncidentVulnerabilityResult, error) {
	c.input, c.operation = input, "vulnerability"
	c.calls++
	return c.result, c.err
}
func (c *incidentVulnerabilityClient) SaveSecurityIncidentRuleRevision(_ context.Context, input map[string]interface{}) (*api.SecurityIncidentVulnerabilityResult, error) {
	c.input, c.operation = input, "save"
	c.calls++
	return c.result, c.err
}
func (c *incidentVulnerabilityClient) PublishSecurityIncidentRuleRevision(_ context.Context, input map[string]interface{}) (*api.SecurityIncidentVulnerabilityResult, error) {
	c.input, c.operation = input, "publish"
	c.calls++
	return c.result, c.err
}
func (c *incidentVulnerabilityClient) GetSecurityIncident(_ context.Context, _ string) (*api.SecurityIncident, error) {
	return c.incident, c.err
}

func incidentRequest(args map[string]interface{}) mcpg.CallToolRequest {
	return mcpg.CallToolRequest{Params: mcpg.CallToolParams{Arguments: args}}
}

func TestHandleSecurityIncidentVulnerabilityWrites_MapsInputsAndResults(t *testing.T) {
	for _, tt := range []struct {
		name       string
		args, want map[string]interface{}
		handle     func(*Server, context.Context, mcpg.CallToolRequest) (*mcpg.CallToolResult, error)
	}{
		{"vulnerability", map[string]interface{}{"confirm": true, "security_incident_id": "incident", "id": "vulnerability", "stable_identifier": "CVE-1", "identifiers": []interface{}{"CVE-1"}, "title": nil, "source_url": "https://example.org"}, map[string]interface{}{"securityIncidentId": "incident", "id": "vulnerability", "stableIdentifier": "CVE-1", "identifiers": []interface{}{"CVE-1"}, "title": nil, "sourceUrl": "https://example.org"}, (*Server).handleSaveSecurityIncidentVulnerability},
		{"save", map[string]interface{}{"confirm": true, "vulnerability_id": "vulnerability", "rule_key": "binary", "evidence": "evidence", "confirmation_reference": nil, "exposure": "vulnerable_code", "confidence": "confirmed", "conditions": map[string]interface{}{"distros": []interface{}{"debian-12"}, "architectures": nil, "source_package": map[string]interface{}{"name": "xz", "version": nil}, "requires_bundled_relationship": false}, "fix_evidence": []interface{}{map[string]interface{}{"kind": "backport", "artifact_purl": "pkg:deb/xz@1", "digest": map[string]interface{}{"alg": "SHA256", "value": " AbC "}, "reference": "https://example.org"}}, "recommendation_kind": "remediation", "recommendation": nil, "supported_match_methods": []interface{}{}, "coverage_limits": "limits", "marker_ids": []interface{}{}, "add_marker_ids": []interface{}{"marker"}}, map[string]interface{}{"vulnerabilityId": "vulnerability", "ruleKey": "binary", "evidence": "evidence", "confirmationReference": nil, "exposure": "vulnerable_code", "confidence": "confirmed", "conditions": map[string]interface{}{"distros": []interface{}{"debian-12"}, "architectures": nil, "sourcePackage": map[string]interface{}{"name": "xz", "version": nil}, "requiresBundledRelationship": false}, "fixEvidence": []interface{}{map[string]interface{}{"kind": "backport", "artifactPurl": "pkg:deb/xz@1", "digest": map[string]interface{}{"alg": "SHA256", "value": " AbC "}, "reference": "https://example.org"}}, "recommendationKind": "remediation", "recommendation": nil, "supportedMatchMethods": []interface{}{}, "coverageLimits": "limits", "markerIds": []interface{}{}, "addMarkerIds": []interface{}{"marker"}}, (*Server).handleSaveSecurityIncidentRuleRevision},
		{"publish", map[string]interface{}{"confirm": true, "revision_id": "revision", "rule_evidence": true, "marker_relevance": true, "match_methods": true, "coverage_limits": true}, map[string]interface{}{"revisionId": "revision", "ruleEvidence": true, "markerRelevance": true, "matchMethods": true, "coverageLimits": true}, (*Server).handlePublishSecurityIncidentRuleRevision},
	} {
		t.Run(tt.name, func(t *testing.T) {
			payload := &api.SecurityIncidentVulnerabilityResult{Vulnerability: map[string]interface{}{"id": "vulnerability", "title": nil}, Revision: map[string]interface{}{"id": "revision", "published": true, "conditions": map[string]interface{}{"source_package": map[string]interface{}{"name": "xz"}}, "fixEvidence": []interface{}{map[string]interface{}{"artifact_purl": "pkg:deb/xz@1"}}}, CoverageSummary: []map[string]interface{}{{"ruleKey": "binary"}}}
			client := &incidentVulnerabilityClient{result: payload}
			server := &Server{client: client}
			result, err := tt.handle(server, context.Background(), incidentRequest(tt.args))
			if err != nil || result.IsError {
				t.Fatalf("result = %#v, err = %v", result, err)
			}
			if client.operation != tt.name || client.calls != 1 || !reflect.DeepEqual(client.input, tt.want) {
				t.Fatalf("operation=%s input=%#v want=%#v", client.operation, client.input, tt.want)
			}
			want := map[string]interface{}{"revision": payload.Revision}
			if tt.name == "vulnerability" {
				want = map[string]interface{}{"vulnerability": payload.Vulnerability}
			}
			if tt.name == "publish" {
				want["coverageSummary"] = []interface{}{map[string]interface{}{"ruleKey": "binary"}}
			}
			if output := toolResultMap(t, result); !reflect.DeepEqual(output, want) {
				t.Fatalf("output=%#v want=%#v", output, want)
			}
			for _, value := range []interface{}{nil, false, "true"} {
				tt.args["confirm"] = value
				guarded, err := tt.handle(server, context.Background(), incidentRequest(tt.args))
				if err != nil || !guarded.IsError || client.calls != 1 {
					t.Fatalf("confirmation %v allowed write", value)
				}
			}
			tt.args["confirm"] = true
			for _, message := range []string{"reviewer_missing", "attestation_missing", "evidence_missing", "coverage_limits_missing", "stable_identifier_missing", "stale_markers:a,b", "no_validated_indicator", "match_methods_mismatch", "newer_revision_exists", "Stable identifier stable_identifier_immutable", "Fix evidence digest missing or invalid"} {
				client.result = &api.SecurityIncidentVulnerabilityResult{Errors: []string{message, "second full error"}}
				failed, err := tt.handle(server, context.Background(), incidentRequest(tt.args))
				if err != nil || !failed.IsError || !strings.Contains(failed.Content[0].(mcpg.TextContent).Text, message+"; second full error") {
					t.Fatalf("lost errors: %#v %v", failed, err)
				}
			}
			client.err = errors.New("GraphQL permission denied")
			failed, _ := tt.handle(server, context.Background(), incidentRequest(tt.args))
			if !failed.IsError || !strings.Contains(failed.Content[0].(mcpg.TextContent).Text, client.err.Error()) {
				t.Fatal("lost GraphQL error")
			}
		})
	}
}

func TestHandleSaveSecurityIncidentRuleRevision_PreservesOmissionAndNull(t *testing.T) {
	for _, tt := range []struct {
		supplied bool
		fixes    interface{}
	}{{false, nil}, {true, nil}, {true, []interface{}{}}} {
		args := map[string]interface{}{"confirm": true, "vulnerability_id": "vulnerability", "rule_key": "binary"}
		want := map[string]interface{}{"vulnerabilityId": "vulnerability", "ruleKey": "binary"}
		if tt.supplied {
			args["conditions"] = nil
			args["fix_evidence"] = tt.fixes
			want["conditions"] = nil
			want["fixEvidence"] = tt.fixes
		}
		client := &incidentVulnerabilityClient{result: &api.SecurityIncidentVulnerabilityResult{Revision: map[string]interface{}{"id": "existing"}}}
		result, err := (&Server{client: client}).handleSaveSecurityIncidentRuleRevision(context.Background(), incidentRequest(args))
		if err != nil || result.IsError || !reflect.DeepEqual(client.input, want) {
			t.Fatalf("input=%#v want=%#v", client.input, want)
		}
	}
}

func TestHandleSaveSecurityIncidentRuleRevision_PreservesIndicatorMethods(t *testing.T) {
	for _, methods := range [][]interface{}{{"cpe"}, {"cpe_range"}, {"cpe", "cpe_range"}, {"cpe", "purl"}, {"purl_range"}, {"purl_range", "purl", "cpe"}} {
		client := &incidentVulnerabilityClient{result: &api.SecurityIncidentVulnerabilityResult{Revision: map[string]interface{}{"supportedMatchMethods": methods}}}
		result, err := (&Server{client: client}).handleSaveSecurityIncidentRuleRevision(context.Background(), incidentRequest(map[string]interface{}{"confirm": true, "vulnerability_id": "vulnerability", "rule_key": "binary", "supported_match_methods": methods}))
		if err != nil || result.IsError || !reflect.DeepEqual(client.input["supportedMatchMethods"], methods) || !reflect.DeepEqual(toolResultMap(t, result)["revision"].(map[string]interface{})["supportedMatchMethods"], methods) {
			t.Fatalf("input=%#v result=%#v err=%v", client.input, result, err)
		}
	}
}

func TestHandleSaveSecurityIncidentRuleRevision_PreservesUnknownNestedKeys(t *testing.T) {
	for _, tt := range []struct {
		name, field, target, message string
		value                        interface{}
	}{
		{"conditions", "conditions", "conditions", "InputObject 'SecurityIncidentRuleConditionsInput' doesn't accept argument 'distro'", map[string]interface{}{"sourcePackage": map[string]interface{}{"name": "xz"}, "distro": []interface{}{"debian-12"}}},
		{"fix_evidence", "fix_evidence", "fixEvidence", "InputObject 'SecurityIncidentFixEvidenceInput' doesn't accept argument 'typo'", []interface{}{map[string]interface{}{"artifactPurl": "pkg:deb/xz@1", "typo": "invalid"}}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			client := &incidentVulnerabilityClient{err: errors.New(tt.message)}
			args := map[string]interface{}{"confirm": true, "vulnerability_id": "vulnerability", "rule_key": "binary", tt.field: tt.value}
			result, err := (&Server{client: client}).handleSaveSecurityIncidentRuleRevision(context.Background(), incidentRequest(args))
			if !reflect.DeepEqual(client.input[tt.target], tt.value) {
				t.Fatalf("nested API input = %#v, want %#v", client.input[tt.target], tt.value)
			}
			if err != nil || !result.IsError || !strings.Contains(result.Content[0].(mcpg.TextContent).Text, tt.message) {
				t.Fatalf("lost API input error: result=%#v err=%v", result, err)
			}
		})
	}
}

func TestHandlePublishSecurityIncidentRuleRevision_RequiresEachAttestation(t *testing.T) {
	for _, field := range []string{"rule_evidence", "marker_relevance", "match_methods", "coverage_limits"} {
		for _, value := range []interface{}{nil, false, "true"} {
			args := map[string]interface{}{"confirm": true, "revision_id": "revision", "rule_evidence": true, "marker_relevance": true, "match_methods": true, "coverage_limits": true}
			if value == nil {
				delete(args, field)
			} else {
				args[field] = value
			}
			client := &incidentVulnerabilityClient{}
			result, err := (&Server{client: client}).handlePublishSecurityIncidentRuleRevision(context.Background(), incidentRequest(args))
			if err != nil || !result.IsError || client.calls != 0 || !strings.Contains(result.Content[0].(mcpg.TextContent).Text, field+" must be true") {
				t.Fatalf("%s=%v allowed write", field, value)
			}
		}
	}
}

func TestHandleAddSecurityIncidentMarkers_MapsRuleLinksAndExactArtifact(t *testing.T) {
	artifact := "  SHA256:AbC\n"
	reason := "unsupported_match_method"
	refs := []interface{}{map[string]interface{}{"vulnerability_stable_identifier": "operator/id;100%", "rule_key": "binary"}}
	client := &fakeLynkClient{addIncidentMarkersResult: &api.AddSecurityIncidentMarkersResult{Markers: []api.SecurityIncidentMarker{{ID: "saved", ArtifactIdentifier: &artifact, RuleRefs: refs, VulnerabilityIdentifiers: []string{"CVE-1"}, Evaluable: false, NotEvaluableReason: &reason}}}}
	request := incidentRequest(map[string]interface{}{"confirm": true, "security_incident_id": "incident", "markers": []interface{}{map[string]interface{}{"marker_type": "component_identity", "artifact_identifier": artifact, "rule_refs": refs}}})
	result, err := (&Server{client: client}).handleAddSecurityIncidentMarkers(context.Background(), request)
	if err != nil || result.IsError {
		t.Fatalf("result=%#v err=%v", result, err)
	}
	want := []api.SecurityIncidentMarkerInput{{MarkerType: "component_identity", ArtifactIdentifier: &artifact, RuleRefs: []api.SecurityIncidentRuleRefInput{{VulnerabilityStableIdentifier: "operator/id;100%", RuleKey: "binary"}}}}
	if !reflect.DeepEqual(client.addIncidentMarkersInput, want) {
		t.Fatalf("inputs=%#v", client.addIncidentMarkersInput)
	}
	marker := toolResultMap(t, result)["markers"].([]interface{})[0].(map[string]interface{})
	if marker["artifactIdentifier"] != artifact || !reflect.DeepEqual(marker["ruleRefs"], refs) || marker["evaluable"] != false || marker["notEvaluableReason"] != reason || !reflect.DeepEqual(marker["vulnerabilityIdentifiers"], []interface{}{"CVE-1"}) {
		t.Fatalf("saved=%#v", marker)
	}
	client.addIncidentMarkersResult = &api.AddSecurityIncidentMarkersResult{Errors: []string{"unknown_rule_ref"}}
	result, _ = (&Server{client: client}).handleAddSecurityIncidentMarkers(context.Background(), request)
	if !result.IsError || !strings.Contains(result.Content[0].(mcpg.TextContent).Text, "unknown_rule_ref") {
		t.Fatalf("lost API error: %#v", result)
	}
}

func TestHandleGetSecurityIncident_PreservesOperatorAndCustomerShapes(t *testing.T) {
	for _, operator := range []bool{true, false} {
		artifact := " exact "
		incident := &api.SecurityIncident{CoverageSummary: []map[string]interface{}{{"conditions": map[string]interface{}{"source_package": map[string]interface{}{"name": "xz"}}, "supportedMatchMethods": []interface{}{"cpe", "purl", "purl_range"}}}, Vulnerabilities: []map[string]interface{}{}, Markers: []api.SecurityIncidentMarker{{ArtifactIdentifier: &artifact, Evaluable: true, VulnerabilityIdentifiers: []string{}}}}
		if operator {
			incident.CreationGate = map[string]interface{}{"allowed": true}
			incident.Vulnerabilities = []map[string]interface{}{{"rules": []interface{}{map[string]interface{}{"key": "binary", "creationGate": map[string]interface{}{"allowed": true}, "latestRevision": map[string]interface{}{"published": true, "supportedMatchMethods": []interface{}{"purl_range"}}, "publishedRevision": map[string]interface{}{"id": "reviewed", "supportedMatchMethods": []interface{}{"purl_range"}}, "revisions": []interface{}{map[string]interface{}{"supportedMatchMethods": []interface{}{"purl_range"}}}}}}}
			incident.Markers[0].RuleRefs = []interface{}{map[string]interface{}{"vulnerability_stable_identifier": "CVE-1", "rule_key": "binary"}}
			incident.Markers[0].VulnerabilityIdentifiers = []string{"CVE-1"}
		}
		result, err := (&Server{client: &incidentVulnerabilityClient{incident: incident}}).handleGetSecurityIncident(context.Background(), incidentRequest(map[string]interface{}{"id": "incident"}))
		if err != nil || result.IsError {
			t.Fatalf("result=%#v err=%v", result, err)
		}
		output := toolResultMap(t, result)
		if !reflect.DeepEqual(output["coverageSummary"], []interface{}{incident.CoverageSummary[0]}) {
			t.Fatalf("coverage=%#v", output)
		}
		if operator {
			if !reflect.DeepEqual(output["vulnerabilities"], []interface{}{incident.Vulnerabilities[0]}) || !reflect.DeepEqual(output["creationGate"], incident.CreationGate) {
				t.Fatalf("operator=%#v", output)
			}
		} else if !reflect.DeepEqual(output["vulnerabilities"], []interface{}{}) || output["creationGate"] != nil {
			t.Fatalf("customer=%#v", output)
		}
		marker := output["markers"].([]interface{})[0].(map[string]interface{})
		if !reflect.DeepEqual(marker["ruleRefs"], incident.Markers[0].RuleRefs) || marker["artifactIdentifier"] != artifact || marker["evaluable"] != true || marker["notEvaluableReason"] != nil {
			t.Fatalf("marker=%#v", marker)
		}
	}
}
