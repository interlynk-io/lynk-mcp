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
	"reflect"
	"testing"

	"github.com/interlynk-io/lynk-mcp/internal/api"
	mcpg "github.com/mark3labs/mcp-go/mcp"
)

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
