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

	"github.com/interlynk-io/lynk-mcp/internal/graphql"
)

func TestSecurityIncidentVulnerabilityWrites_MapsRelayInputsAndPayloads(t *testing.T) {
	for _, operation := range []struct {
		field, inputType string
		input            map[string]interface{}
		write            func(*Client, context.Context, map[string]interface{}) (*SecurityIncidentVulnerabilityResult, error)
	}{
		{"saveSecurityIncidentVulnerability", "SaveVulnerabilityInput!", map[string]interface{}{"securityIncidentId": "incident", "id": "vulnerability", "sourceUrl": nil, "identifiers": []string{}}, (*Client).SaveSecurityIncidentVulnerability},
		{"saveSecurityIncidentRuleRevision", "SaveRuleRevisionInput!", map[string]interface{}{"vulnerabilityId": "vulnerability", "ruleKey": "binary", "recommendation": nil, "markerIds": []string{}, "supportedMatchMethods": []string{}, "conditions": map[string]interface{}{"sourcePackage": map[string]interface{}{"name": "xz"}}, "fixEvidence": []interface{}{map[string]interface{}{"artifactPurl": "pkg:deb/xz@1", "digest": map[string]interface{}{"alg": "sha256", "value": " AbC "}}}}, (*Client).SaveSecurityIncidentRuleRevision},
		{"publishSecurityIncidentRuleRevision", "PublishRuleRevisionInput!", map[string]interface{}{"revisionId": "revision", "ruleEvidence": true, "markerRelevance": true, "matchMethods": true, "coverageLimits": true}, (*Client).PublishSecurityIncidentRuleRevision},
	} {
		t.Run(operation.field, func(t *testing.T) {
			for _, failed := range []bool{false, true} {
				payload := `{"vulnerability":{"id":"vulnerability","sourceUrl":null},"revision":{"id":"revision","conditions":{"source_package":{"name":"xz"}},"fixEvidence":[{"artifact_purl":"pkg:deb/xz@1"}],"published":true,"supportedMatchMethods":["purl_range"]},"coverageSummary":[{"ruleKey":"binary","supportedMatchMethods":["cpe","purl","purl_range"],"validatedIndicatorCount":1}],"errors":[]}`
				if failed {
					payload = `{"vulnerability":null,"revision":null,"coverageSummary":null,"errors":["reviewer_missing","stale_markers:a,b","newer_revision_exists","Fix evidence digest missing or invalid"]}`
				}
				gql := &fakeGraphQLExecutor{pages: []string{`{"` + operation.field + `":` + payload + `}`}}
				result, err := operation.write(&Client{gql: gql}, context.Background(), operation.input)
				if err != nil {
					t.Fatal(err)
				}
				var want SecurityIncidentVulnerabilityResult
				if err := json.Unmarshal([]byte(payload), &want); err != nil {
					t.Fatal(err)
				}
				if !reflect.DeepEqual(*result, want) {
					t.Fatalf("payload = %#v, want %#v", result, want)
				}
				if !reflect.DeepEqual(gql.requests, []map[string]interface{}{{"input": operation.input}}) {
					t.Fatalf("Relay variables = %#v", gql.requests)
				}
				query := gql.queries[0]
				for _, selection := range []string{"$input: " + operation.inputType, operation.field + "(input: $input)", "errors"} {
					if !strings.Contains(query, selection) {
						t.Errorf("query missing %q: %s", selection, query)
					}
				}
				fields := []string{"vulnerability", "stableIdentifier", "identifiers", "title", "sourceUrl"}
				if operation.field != "saveSecurityIncidentVulnerability" {
					fields = append(strings.Fields("revision id ruleKey revisionNumber published evidence confirmationReference exposure confidence conditions fixEvidence recommendationKind recommendation supportedMatchMethods coverageLimits markerIds createdAt createdById reviewedAt reviewedById vulnerabilitySnapshot"), "reviewedBy { id }")
				}
				if operation.field == "publishSecurityIncidentRuleRevision" {
					fields = append(fields, strings.Fields("coverageSummary stableIdentifier identifiers title sourceUrl ruleRevisionId validatedIndicatorCount")...)
				}
				for _, field := range fields {
					if !strings.Contains(query, field) {
						t.Errorf("query omits %s", field)
					}
				}
			}
		})
	}
}

func TestSecurityIncidentVulnerabilityWrites_PropagatesGraphQLErrors(t *testing.T) {
	want := errors.New("GraphQL: permission denied")
	client := &Client{gql: errGraphQLExecutor{err: want}}
	for _, write := range []func(context.Context, map[string]interface{}) (*SecurityIncidentVulnerabilityResult, error){client.SaveSecurityIncidentVulnerability, client.SaveSecurityIncidentRuleRevision, client.PublishSecurityIncidentRuleRevision} {
		if _, err := write(context.Background(), nil); !errors.Is(err, want) {
			t.Fatalf("error = %v", err)
		}
	}
}

func TestSecurityIncidentRuleRevision_PreservesIndicatorMethodsAndMismatch(t *testing.T) {
	for _, methods := range [][]string{{"cpe"}, {"cpe_range"}, {"cpe", "cpe_range"}, {"cpe", "purl"}, {"purl_range"}, {"purl_range", "purl", "cpe"}} {
		payload, err := json.Marshal(map[string]interface{}{"saveSecurityIncidentRuleRevision": map[string]interface{}{"revision": map[string]interface{}{"supportedMatchMethods": methods}, "errors": []string{}}})
		if err != nil {
			t.Fatal(err)
		}
		gql := &fakeGraphQLExecutor{pages: []string{string(payload), `{"publishSecurityIncidentRuleRevision":{"errors":["match_methods_mismatch"]}}`}}
		client := &Client{gql: gql}
		input := map[string]interface{}{"vulnerabilityId": "vulnerability", "ruleKey": "binary", "supportedMatchMethods": methods}
		result, err := client.SaveSecurityIncidentRuleRevision(context.Background(), input)
		if err != nil {
			t.Fatal(err)
		}
		want := make([]interface{}, len(methods))
		for i, method := range methods {
			want[i] = method
		}
		if !reflect.DeepEqual(gql.requests[0]["input"], input) || !reflect.DeepEqual(result.Revision["supportedMatchMethods"], want) {
			t.Fatalf("request=%#v revision=%#v", gql.requests, result.Revision)
		}
		published, err := client.PublishSecurityIncidentRuleRevision(context.Background(), map[string]interface{}{"revisionId": "revision"})
		if err != nil || !reflect.DeepEqual(published.Errors, []string{"match_methods_mismatch"}) {
			t.Fatalf("result=%#v err=%v", published, err)
		}
	}
}

func TestAddSecurityIncidentMarkers_MapsRuleLinksAndArtifact(t *testing.T) {
	artifact := "  SHA256:AbC\n"
	input := []SecurityIncidentMarkerInput{{MarkerType: "component_identity", ArtifactIdentifier: &artifact, RuleRefs: []SecurityIncidentRuleRefInput{{VulnerabilityStableIdentifier: "operator/id;100%", RuleKey: "binary"}}}}
	for _, payload := range []string{
		`{"markers":[{"id":"marker","artifactIdentifier":"  SHA256:AbC\n","ruleRefs":[{"vulnerability_stable_identifier":"operator/id;100%","rule_key":"binary"}],"vulnerabilityIdentifiers":["CVE-1"],"evaluable":false,"notEvaluableReason":"unsupported"}],"errors":[]}`,
		`{"markers":null,"errors":["unknown_rule_ref"]}`,
	} {
		gql := &fakeGraphQLExecutor{pages: []string{`{"addSecurityIncidentMarkers":` + payload + `}`}}
		result, err := (&Client{gql: gql}).AddSecurityIncidentMarkers(context.Background(), "incident", input)
		if err != nil {
			t.Fatal(err)
		}
		encoded, _ := json.Marshal(gql.requests[0])
		var variables map[string]interface{}
		if err := json.Unmarshal(encoded, &variables); err != nil {
			t.Fatal(err)
		}
		marker := variables["markers"].([]interface{})[0].(map[string]interface{})
		want := map[string]interface{}{"markerType": "component_identity", "artifactIdentifier": artifact, "ruleRefs": []interface{}{map[string]interface{}{"vulnerabilityStableIdentifier": "operator/id;100%", "ruleKey": "binary"}}}
		if variables["securityIncidentId"] != "incident" || !reflect.DeepEqual(marker, want) {
			t.Fatalf("variables = %#v", variables)
		}
		for _, field := range []string{"cpe", "artifactIdentifier", "ruleRefs", "vulnerabilityIdentifiers", "evaluable", "notEvaluableReason"} {
			if !strings.Contains(gql.queries[0], field) {
				t.Errorf("query omits %s", field)
			}
		}
		if strings.Contains(payload, "unknown_rule_ref") {
			if !reflect.DeepEqual(result.Errors, []string{"unknown_rule_ref"}) || len(result.Markers) != 0 {
				t.Fatalf("result = %#v", result)
			}
		} else if m := result.Markers[0]; m.ArtifactIdentifier == nil || *m.ArtifactIdentifier != artifact || m.Evaluable || m.NotEvaluableReason == nil || *m.NotEvaluableReason != "unsupported" || !reflect.DeepEqual(m.VulnerabilityIdentifiers, []string{"CVE-1"}) || m.RuleRefs.([]interface{})[0].(map[string]interface{})["rule_key"] != "binary" {
			t.Fatalf("saved marker = %#v", m)
		}
	}
}

func TestGetSecurityIncident_PreservesOperatorAndCustomerShapes(t *testing.T) {
	for _, operator := range []bool{true, false} {
		payload := `{"coverageSummary":[{"conditions":{"source_package":{"name":"xz"}},"ruleKey":"binary","supportedMatchMethods":["cpe","purl","purl_range"]}],"vulnerabilities":[],"creationGate":null,"markers":[{"id":"marker","artifactIdentifier":" exact ","ruleRefs":null,"vulnerabilityIdentifiers":[],"evaluable":true,"notEvaluableReason":null}]}`
		if operator {
			payload = `{"coverageSummary":[{"conditions":{"source_package":{"name":"xz"}},"ruleKey":"binary","supportedMatchMethods":["cpe","purl","purl_range"]}],"creationGate":{"allowed":true},"vulnerabilities":[{"rules":[{"key":"binary","creationGate":{"allowed":true},"latestRevision":{"published":true,"supportedMatchMethods":["purl_range"]},"publishedRevision":{"id":"reviewed","supportedMatchMethods":["purl_range"]},"revisions":[{"id":"reviewed","supportedMatchMethods":["purl_range"]}]}]}],"markers":[{"id":"marker","artifactIdentifier":" exact ","ruleRefs":[{"vulnerability_stable_identifier":"CVE-1","rule_key":"binary"}],"vulnerabilityIdentifiers":["CVE-1"],"evaluable":true,"notEvaluableReason":null}]}`
		}
		gql := &fakeGraphQLExecutor{pages: []string{`{"securityIncident":` + payload + `}`}}
		client := &Client{gql: gql}
		incident, err := client.GetSecurityIncident(context.Background(), "incident")
		if err != nil {
			t.Fatal(err)
		}
		var raw map[string]interface{}
		if err := json.Unmarshal([]byte(payload), &raw); err != nil {
			t.Fatal(err)
		}
		for key, value := range map[string]interface{}{"coverageSummary": incident.CoverageSummary, "vulnerabilities": incident.Vulnerabilities, "creationGate": incident.CreationGate} {
			encoded, _ := json.Marshal(value)
			var normalized interface{}
			if err := json.Unmarshal(encoded, &normalized); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(normalized, raw[key]) {
				t.Errorf("%s = %#v, want %#v", key, normalized, raw[key])
			}
		}
		marker := incident.Markers[0]
		if marker.ArtifactIdentifier == nil || *marker.ArtifactIdentifier != " exact " || !marker.Evaluable || marker.NotEvaluableReason != nil {
			t.Fatalf("marker = %#v", marker)
		}
		if operator != (marker.RuleRefs != nil) || operator != (len(marker.VulnerabilityIdentifiers) != 0) {
			t.Fatalf("visibility = %#v", marker)
		}
		for _, query := range gql.queries {
			for _, field := range []string{"coverageSummary", "conditions", "creationGate", "vulnerabilities", "rules", "latestRevision", "publishedRevision", "revisions", "evidence", "reviewedBy { id }", "artifactIdentifier", "ruleRefs", "vulnerabilityIdentifiers", "evaluable", "notEvaluableReason"} {
				if !strings.Contains(query, field) {
					t.Errorf("query omits %s", field)
				}
			}
		}
	}
}

func TestSecurityIncidentQueries_ScopesReviewFieldsToDetail(t *testing.T) {
	for name, query := range map[string]string{
		"list":    graphql.SecurityIncidentsQuery,
		"create":  graphql.SecurityIncidentCreateMutation,
		"update":  graphql.SecurityIncidentUpdateMutation,
		"publish": graphql.SecurityIncidentPublishMutation,
		"resolve": graphql.SecurityIncidentResolveMutation,
		"archive": graphql.SecurityIncidentArchiveMutation,
		"rerun":   graphql.SecurityIncidentRerunImpactScanMutation,
	} {
		for _, field := range []string{"coverageSummary", "creationGate", "vulnerabilities", "latestRevision", "publishedRevision", "revisions"} {
			if strings.Contains(query, field) {
				t.Errorf("%s unexpectedly selects %s", name, field)
			}
		}
		for _, field := range []string{"cpe", "artifactIdentifier", "ruleRefs", "vulnerabilityIdentifiers", "evaluable", "notEvaluableReason"} {
			if !strings.Contains(query, field) {
				t.Errorf("%s omits shared marker field %s", name, field)
			}
		}
	}
}
