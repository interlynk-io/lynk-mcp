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
	"strings"

	"github.com/interlynk-io/lynk-mcp/internal/graphql"
)

type SecurityIncidentMatchResult struct {
	RunID          *string                  `json:"runId"`
	Status         *string                  `json:"status"`
	Approval       map[string]interface{}   `json:"approval"`
	VariantMarkers []map[string]interface{} `json:"variantMarkers"`
	Errors         []string                 `json:"errors"`
}

func (c *Client) RunSecurityIncidentMatchComparison(ctx context.Context, input map[string]interface{}) (*SecurityIncidentMatchResult, error) {
	var response struct {
		Result SecurityIncidentMatchResult `json:"runSecurityIncidentMatchComparison"`
	}
	if err := c.gql.Execute(ctx, graphql.RunSecurityIncidentMatchComparisonMutation, map[string]interface{}{"input": input}, &response); err != nil {
		return nil, err
	}
	return &response.Result, nil
}

func (c *Client) GetSecurityIncidentMatchComparison(ctx context.Context, runID, reportIncidentID string, includeContent bool) (map[string]interface{}, error) {
	query := graphql.SecurityIncidentMatchComparisonQuery
	if includeContent && reportIncidentID != "" {
		query = strings.Replace(query, "ready filename contentType", "ready filename contentType content", 1)
	}
	var response struct {
		Run map[string]interface{} `json:"securityIncidentMatchComparison"`
	}
	if err := c.gql.Execute(ctx, query, map[string]interface{}{"runId": runID}, &response); err != nil {
		return nil, err
	}
	if reports, ok := response.Run["reports"].([]interface{}); ok {
		for _, value := range reports {
			report, ok := value.(map[string]interface{})
			if !ok {
				continue
			}
			if download, ok := report["download"].(map[string]interface{}); ok {
				if !includeContent || !strings.EqualFold(reportIncidentID, stringValue(report["incidentId"])) || reportIncidentID == "" {
					delete(download, "content")
				}
			}
		}
	}
	return response.Run, nil
}

func stringValue(value interface{}) string { result, _ := value.(string); return result }

func (c *Client) ListSecurityIncidentMatchComparisons(ctx context.Context, input map[string]interface{}) (map[string]interface{}, error) {
	var response struct {
		Runs map[string]interface{} `json:"securityIncidentMatchComparisons"`
	}
	if err := c.gql.Execute(ctx, graphql.SecurityIncidentMatchComparisonsQuery, input, &response); err != nil {
		return nil, err
	}
	return response.Runs, nil
}

func (c *Client) GetSecurityIncidentMatchingApprovals(ctx context.Context, includeRevoked bool) ([]map[string]interface{}, error) {
	var response struct {
		Approvals []map[string]interface{} `json:"securityIncidentMatchingApprovals"`
	}
	if err := c.gql.Execute(ctx, graphql.SecurityIncidentMatchingApprovalsQuery, map[string]interface{}{"includeRevoked": includeRevoked}, &response); err != nil {
		return nil, err
	}
	return response.Approvals, nil
}

func (c *Client) ApproveSecurityIncidentMatchMethod(ctx context.Context, input map[string]interface{}) (*SecurityIncidentMatchResult, error) {
	var response struct {
		Result SecurityIncidentMatchResult `json:"approveSecurityIncidentMatchMethod"`
	}
	if err := c.gql.Execute(ctx, graphql.ApproveSecurityIncidentMatchMethodMutation, map[string]interface{}{"input": input}, &response); err != nil {
		return nil, err
	}
	return &response.Result, nil
}

func (c *Client) RevokeSecurityIncidentMatchMethod(ctx context.Context, input map[string]interface{}) (*SecurityIncidentMatchResult, error) {
	var response struct {
		Result SecurityIncidentMatchResult `json:"revokeSecurityIncidentMatchMethod"`
	}
	if err := c.gql.Execute(ctx, graphql.RevokeSecurityIncidentMatchMethodMutation, map[string]interface{}{"input": input}, &response); err != nil {
		return nil, err
	}
	return &response.Result, nil
}
