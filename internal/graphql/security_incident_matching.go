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

package graphql

const matchingApprovalFields = `matchMethod runId reviewerEmail approvedAt revokedAt catalogDigest approvedBy { id email } revokedBy { id email }`
const matchingRunListFields = `runId kind status inventoryScope diagnostic organizationIds incidentIds requestedBy { id name email } unitsTotal unitsCompleted createdAt completedAt error`
const matchingRunFields = matchingRunListFields + ` catalogDigest catalogSnapshot baseline baselineDate draftMarker summary sample reports { incidentId download { ready filename contentType } }`

const RunSecurityIncidentMatchComparisonMutation = `mutation RunComparison($input: RunMatchComparisonInput!) { runSecurityIncidentMatchComparison(input: $input) { runId status errors } }`
const SecurityIncidentMatchComparisonQuery = `query Comparison($runId: Uuid!) { securityIncidentMatchComparison(runId: $runId) { ` + matchingRunFields + ` } }`
const SecurityIncidentMatchComparisonsQuery = `query Comparisons($kind: SecurityIncidentMatchComparisonKind, $incidentId: Uuid, $first: Int, $after: String) { securityIncidentMatchComparisons(kind: $kind, incidentId: $incidentId, first: $first, after: $after) { nodes { ` + matchingRunListFields + ` } pageInfo { hasNextPage endCursor } } }`
const SecurityIncidentMatchingApprovalsQuery = `query Approvals($includeRevoked: Boolean) { securityIncidentMatchingApprovals(includeRevoked: $includeRevoked) { ` + matchingApprovalFields + ` } }`
const ApproveSecurityIncidentMatchMethodMutation = `mutation ApproveMethod($input: ApproveMatchMethodInput!) { approveSecurityIncidentMatchMethod(input: $input) { errors approval { ` + matchingApprovalFields + ` } } }`
const RevokeSecurityIncidentMatchMethodMutation = `mutation RevokeMethod($input: RevokeMatchMethodInput!) { revokeSecurityIncidentMatchMethod(input: $input) { errors approval { ` + matchingApprovalFields + ` } variantMarkers { id markerType purl cpe versionRange componentName componentVersion active } } }`
