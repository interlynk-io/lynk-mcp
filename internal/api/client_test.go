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
	"slices"
	"strings"
	"testing"
)

func TestGetBasicOrganization_UsesMinimalQuery(t *testing.T) {
	gql := &fakeGraphQLExecutor{
		pages: []string{
			`{
				"organization": {
					"name": "Interlynk"
				}
			}`,
		},
	}
	client := &Client{gql: gql}

	org, err := client.GetBasicOrganization(context.Background())
	if err != nil {
		t.Fatalf("GetBasicOrganization returned error: %v", err)
	}
	if org.Name != "Interlynk" {
		t.Fatalf("Name = %q, want Interlynk", org.Name)
	}

	query := gql.queries[0]
	if strings.Contains(query, "organizationMetric") {
		t.Fatalf("basic organization query should not request metrics: %s", query)
	}
	for _, field := range []string{"projectCount", "versionCount", "componentCount"} {
		if strings.Contains(query, field) {
			t.Fatalf("basic organization query should not request %s: %s", field, query)
		}
	}
}

func TestGetOrganization_CanSkipLiveMetrics(t *testing.T) {
	const identity = `"id":"org-1","name":"Example","email":"ops@example.com","url":"https://example.com","status":"approved","tier":"enterprise","updatedAt":"2026-04-16T23:00:09Z"`
	gql := &fakeGraphQLExecutor{pages: []string{
		`{"organization":{` + identity + `},"organizationMetric":{"projectCount":2,"versionCount":3,"componentCount":4,"vulnsMetric":{"high":5}}}`,
		`{"organization":{` + identity + `}}`,
	}}
	client := &Client{gql: gql}

	full, err := client.GetOrganization(t.Context(), true)
	if err != nil {
		t.Fatal(err)
	}
	lightweight, err := client.GetOrganization(t.Context(), false)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(gql.queries[0], "organizationMetric") || strings.Contains(gql.queries[1], "organizationMetric") {
		t.Fatalf("unexpected organization selections: %q", gql.queries)
	}
	for _, field := range []string{"id", "name", "email", "url", "status", "tier", "updatedAt"} {
		if !slices.Contains(strings.Fields(gql.queries[1]), field) {
			t.Errorf("identity query did not select %q", field)
		}
	}
	if full.Name != "Example" || full.Metrics == nil || full.Metrics.ComponentCount != 4 {
		t.Fatalf("unexpected organization with metrics: %#v", full)
	}
	full.Metrics = nil
	if !reflect.DeepEqual(full, lightweight) {
		t.Fatalf("identity response = %#v, want %#v", lightweight, full)
	}
}
