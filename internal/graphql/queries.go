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

// GraphQL query strings for the Lynk API

const (
	// BasicOrganizationQuery fetches the minimal organization information used
	// by quick connection checks.
	BasicOrganizationQuery = `
		query GetBasicOrganization {
			organization {
				name
			}
		}
	`

	// OrganizationQuery fetches organization information with metrics
	OrganizationQuery = `
		query GetOrganization {
			organization {
				id
				name
				email
				url
				status
				tier
				updatedAt
			}
			organizationMetric {
				projectCount
				versionCount
				componentCount
				vulnsMetric
			}
		}
	`

	// OrganizationIdentityQuery returns the complete identity without live counts.
	OrganizationIdentityQuery = `
		query GetOrganizationIdentity {
			organization {
				id
				name
				email
				url
				status
				tier
				updatedAt
			}
		}
	`

	// LabelsQuery fetches labels with pagination.
	LabelsQuery = `
		query GetLabels($first: Int, $after: String, $search: String) {
			labels(first: $first, after: $after, search: $search) {
				nodes {
					id
					name
					color
					organizationId
					createdAt
					updatedAt
				}
				totalCount
				pageInfo {
					hasNextPage
					hasPreviousPage
					startCursor
					endCursor
				}
			}
		}
	`

	// ProjectGroupsQuery fetches project groups with pagination
	ProjectGroupsQuery = `
		query GetProjectGroups($first: Int, $after: String, $search: String, $labelIds: [Uuid!]) {
			organization {
				projectGroups(first: $first, after: $after, search: $search, labelIds: $labelIds) {
					nodes {
						id
						name
						description
						enabled
						organizationId
						updatedAt
						sbomsCount
						labels {
							id
							name
							color
							organizationId
							createdAt
							updatedAt
						}
						importedRepository {
							__typename
							... on GithubRepository {
								id
								name
								fullName
								owner
								defaultBranch
								importStatus
								webhookEnabled
							}
							... on BitbucketRepository {
								id
								name
								fullName
								slug
								workspace
								importStatus
								webhookEnabled
							}
							... on GitlabRepository {
								id
								name
								fullPath
								gitlabId
								importStatus
								webhookEnabled
							}
						}
						projects(first: 100) {
							nodes {
								externalIssueTrackerSettings {
									provider
									projectKey
								}
							}
						}
					}
					totalCount
					pageInfo {
						hasNextPage
						hasPreviousPage
						startCursor
						endCursor
					}
				}
			}
		}
	`

	// ProjectGroupQuery fetches a single project group by ID
	ProjectGroupQuery = `
		query GetProjectGroup($id: Uuid!, $projectsFirst: Int, $projectsAfter: String) {
			projectGroup(id: $id) {
				id
				name
				description
				enabled
				organizationId
				updatedAt
				sbomsCount
				labels {
					id
					name
					color
					organizationId
					createdAt
					updatedAt
				}
				importedRepository {
					__typename
					... on GithubRepository {
						id
						name
						fullName
						owner
						defaultBranch
						importStatus
						webhookEnabled
					}
					... on BitbucketRepository {
						id
						name
						fullName
						slug
						workspace
						importStatus
						webhookEnabled
					}
					... on GitlabRepository {
						id
						name
						fullPath
						gitlabId
						importStatus
						webhookEnabled
					}
				}
				projects(first: $projectsFirst, after: $projectsAfter) {
					nodes {
						id
						name
						description
						enabled
						updatedAt
						sbomsCount
						externalIssueTrackerSettings {
							id
							provider
							projectKey
							issueType
							assignee
							reporter
							epic
							components
							enableJiraSync
							updatedAt
						}
					}
					pageInfo {
						hasNextPage
						endCursor
					}
				}
			}
		}
	`

	// ProjectQuery fetches a single project by ID
	ProjectQuery = `
		query GetProject($id: Uuid!) {
			project(id: $id) {
				id
				name
				description
				enabled
				projectGroupId
				updatedAt
				sbomsCount
				externalIssueTrackerSettings {
					id
					provider
					projectKey
					issueType
					assignee
					reporter
					epic
					components
					enableJiraSync
					updatedAt
				}
				projectGroup {
					id
					name
					importedRepository {
						__typename
						... on GithubRepository {
							id
							name
							fullName
							owner
							defaultBranch
							importStatus
							webhookEnabled
						}
						... on BitbucketRepository {
							id
							name
							fullName
							slug
							workspace
							importStatus
							webhookEnabled
						}
						... on GitlabRepository {
							id
							name
							fullPath
							gitlabId
							importStatus
							webhookEnabled
						}
					}
				}
			}
		}
	`

	// ProjectSbomsQuery fetches SBOMs for a project
	ProjectSbomsQuery = `
		query GetProjectSboms($projectId: Uuid!, $first: Int, $after: String, $lifestage: [ProductLifecycleStageEnum!], $orderBy: SbomOrderByInput) {
			project(id: $projectId) {
				sbomVersions(first: $first, after: $after, lifestage: $lifestage, orderBy: $orderBy) {
					nodes {
						id
						projectVersion
						spec
						specVersion
						format
						lifecycle
						createdAt
						updatedAt
						projectId
						stats {
							compCount
							compPurlCount
							compCpeCount
							compLicenseCount
							compSupplierCount
							vulnStats
						}
					}
					totalCount
					pageInfo {
						hasNextPage
						hasPreviousPage
						startCursor
						endCursor
					}
				}
			}
		}
	`

	// ProjectVersionsSearchQuery searches SBOM versions across the organization
	ProjectVersionsSearchQuery = `
		query SearchProjectVersions($search: String!, $first: Int, $after: String) {
			projectVersions(search: $search, first: $first, after: $after) {
				nodes {
					id
					projectVersion
					spec
					specVersion
					format
					lifecycle
					createdAt
					updatedAt
					projectId
					stats {
						compCount
						compPurlCount
						compCpeCount
						compLicenseCount
						compSupplierCount
						vulnStats
					}
					project {
						id
						name
						projectGroupId
						projectGroup {
							id
							name
						}
					}
				}
				totalCount
				pageInfo {
					hasNextPage
					endCursor
				}
			}
		}
	`

	// SbomQuery fetches a single SBOM by ID
	SbomQuery = `
		query GetSbom($sbomId: Uuid!) {
			sbom(sbomId: $sbomId) {
				id
				projectVersion
				spec
				specVersion
				format
				lifecycle
				createdAt
				updatedAt
				projectId
				stats {
					compCount
					compPurlCount
					compCpeCount
					compLicenseCount
					compSupplierCount
					vulnStats
				}
				project {
					id
					name
					projectGroupId
				}
			}
		}
	`

	// SbomRelationsQuery fetches the parents and children of an SBOM. Parents are all
	// ancestors (connectedSboms). Children are direct parts, or all descendants when $deep is true.
	SbomRelationsQuery = `
		query GetSbomRelations($sbomId: Uuid!, $deep: Boolean!) {
			sbom(sbomId: $sbomId) {
				id
				parents: connectedSboms {
					id
					projectVersion
					project {
						id
						name
						projectGroup {
							id
							name
						}
					}
				}
				directChildren: sbomParts @skip(if: $deep) {
					part {
						id
						projectVersion
						project {
							id
							name
							projectGroup {
								id
								name
							}
						}
					}
				}
				descendants: deepParts @include(if: $deep) {
					id
					projectVersion
					project {
						id
						name
						projectGroup {
							id
							name
						}
					}
				}
			}
		}
	`

	// SbomsCompVulnQuery returns the component vulnerabilities visible from an SBOM,
	// including those from its parts, for the given component vulnerability IDs.
	SbomsCompVulnQuery = `
		query GetSbomsCompVuln($sbomIds: [Uuid!]!, $componentVulnIds: [Uuid!]!) {
			sbomsCompVuln(sbomIds: $sbomIds, componentVulnIds: $componentVulnIds) {
				id
				isPart
				sbomId
			}
		}
	`

	// SbomComponentsQuery fetches components for an SBOM
	SbomComponentsQuery = `
		query GetSbomComponents($sbomId: Uuid!, $first: Int, $after: String, $search: String, $kind: [String!], $direct: Boolean) {
			sbom(sbomId: $sbomId) {
				components(sbomId: $sbomId, first: $first, after: $after, search: $search, kind: $kind, direct: $direct) {
					nodes {
						id
						name
						version
						kind
						purl
						cpes
						licensesExp
						group
						description
						primary
						internal
						sbomId
						stats {
							vulnStats
							vulnTotalCount
						}
						updatedAt
					}
					totalCount
					pageInfo {
						hasNextPage
						hasPreviousPage
						startCursor
						endCursor
					}
				}
			}
		}
	`

	// ComponentQuery fetches a single component by ID
	ComponentQuery = `
		query GetComponent($id: Uuid!, $sbomId: Uuid!) {
			component(id: $id, sbomId: $sbomId) {
				id
				name
				version
				kind
				purl
				cpes
				licensesExp
				group
				description
				primary
				internal
				sbomId
				stats {
					vulnStats
					vulnTotalCount
				}
				updatedAt
				sbom {
					id
					projectVersion
					project {
						id
						name
					}
				}
			}
		}
	`

	// SbomDownloadQuery fetches SBOM download readiness and content
	SbomDownloadQuery = `
		query DownloadSbom($sbomId: Uuid!, $spec: SbomSpec, $specVersion: String, $includeVulns: Boolean, $includeFiles: Boolean, $lite: Boolean, $dontPackageSbom: Boolean, $original: Boolean, $excludeParts: Boolean, $includeSupportStatus: Boolean, $supportLevelOnly: Boolean, $redactInternalComponents: Boolean, $tlpClassificationOverride: TlpClassificationEnum, $requireCompleted: [SbomProcessingStageEnum!]) {
			sbom(sbomId: $sbomId) {
				download(sbomId: $sbomId, spec: $spec, specVersion: $specVersion, includeVulns: $includeVulns, includeFiles: $includeFiles, lite: $lite, dontPackageSbom: $dontPackageSbom, original: $original, excludeParts: $excludeParts, includeSupportStatus: $includeSupportStatus, supportLevelOnly: $supportLevelOnly, redactInternalComponents: $redactInternalComponents, tlpClassificationOverride: $tlpClassificationOverride, requireCompleted: $requireCompleted) {
					ready
					filename
					contentType
					content
					processingStatus {
						automation
						policyScan
						vulnScan
					}
				}
			}
		}
	`

	// ComponentUpdateMutation updates mutable component metadata for an SBOM component
	ComponentUpdateMutation = `
		mutation UpdateComponent($id: Uuid!, $sbomId: Uuid!, $kind: String, $name: String, $description: String, $copyright: String, $version: String, $group: String, $licenses: LicenseInput, $cpes: [String!], $purl: String, $primary: Boolean, $internal: Boolean, $generateUniqueId: Boolean, $scope: String, $notice: String, $checksums: [ChecksumInput!], $externalUrls: [ExternalUrlInput!]) {
			componentUpdate(
				input: {id: $id, sbomId: $sbomId, kind: $kind, name: $name, copyright: $copyright, description: $description, version: $version, group: $group, licenses: $licenses, cpes: $cpes, purl: $purl, scope: $scope, primary: $primary, internal: $internal, generateUniqueId: $generateUniqueId, notice: $notice, checksums: $checksums, externalUrls: $externalUrls}
			) {
				component {
					id
					name
					version
					kind
					purl
					cpes
					licensesExp
					group
					description
					scope
					copyright
					primary
					internal
					uniqueId
					sbomId
					notice
					supportLevel
					endOfSupport
					checksums {
						alg
						content
					}
					externalUrls {
						name
						url
					}
				}
				errors
			}
		}
	`

	// ComponentSupportLevelCreateMutation creates the support level record for a component
	ComponentSupportLevelCreateMutation = `
		mutation CreateComponentSupportLevel($componentId: Uuid!, $level: ComponentSupportLevelValues, $endDate: ISO8601DateTime, $notes: String, $retainManualOverrideFor: Int, $supplierDescription: String) {
			componentSupportLevelCreate(
				input: {componentId: $componentId, level: $level, endDate: $endDate, notes: $notes, retainManualOverrideFor: $retainManualOverrideFor, supplierDescription: $supplierDescription}
			) {
				componentSupportLevel {
					id
					componentId
					level
					endDate
					notes
					retainManualOverrideFor
					supplierDescription
				}
				errors
			}
		}
	`

	// ComponentSupportLevelUpdateMutation updates an existing component support level record
	ComponentSupportLevelUpdateMutation = `
		mutation UpdateComponentSupportLevel($id: Uuid!, $level: ComponentSupportLevelValues, $endDate: ISO8601DateTime, $notes: String, $retainManualOverrideFor: Int, $supplierDescription: String) {
			componentSupportLevelUpdate(
				input: {id: $id, level: $level, endDate: $endDate, notes: $notes, retainManualOverrideFor: $retainManualOverrideFor, supplierDescription: $supplierDescription}
			) {
				componentSupportLevel {
					id
					componentId
					level
					endDate
					notes
					retainManualOverrideFor
					supplierDescription
				}
				errors
			}
		}
	`

	// ComponentSupplierUpdateMutation updates a component supplier
	ComponentSupplierUpdateMutation = `
		mutation UpdateComponentSupplier($id: Uuid!, $name: String, $url: String, $contactName: String, $contactEmail: String) {
			compSupplierUpdate(
				input: {id: $id, name: $name, url: $url, contactName: $contactName, contactEmail: $contactEmail}
			) {
				compSupplier {
					id
					name
					url
					contactName
					contactEmail
				}
				errors
			}
		}
	`

	// ComponentVexUpdateMutation updates VEX data for a component vulnerability
	ComponentVexUpdateMutation = `
		mutation UpdateComponentVex($componentVulnId: Uuid!, $currentSbomId: Uuid!, $vexStatusId: Uuid, $vexJustificationId: Uuid, $cdxResponseId: Uuid, $note: String, $impact: String, $detail: String, $action: String, $fixedIn: String, $propagateVex: Boolean, $resolutionDate: ISO8601Date, $componentVulnCustomFieldAttributes: [ComponentVulnCustomFieldAttributesInput!]) {
			componentVexUpdate(
				input: {componentVulnId: $componentVulnId, currentSbomId: $currentSbomId, vexStatusId: $vexStatusId, vexJustificationId: $vexJustificationId, cdxResponseId: $cdxResponseId, note: $note, impact: $impact, detail: $detail, action: $action, fixedIn: $fixedIn, propagateVex: $propagateVex, resolutionDate: $resolutionDate, componentVulnCustomFieldAttributes: $componentVulnCustomFieldAttributes}
			) {
				componentVuln {
					id
					componentId
					vulnId
					sbomId
					fixedIn
					detail
					impact
					actionStmt
					vexStatus {
						id
						name
					}
					vexJustification {
						id
						name
					}
				}
				errors
			}
		}
	`

	// ComponentVexBulkUpdateMutation updates VEX data for multiple component vulnerabilities
	ComponentVexBulkUpdateMutation = `
		mutation BulkUpdateComponentVex($componentVulnIds: [Uuid!]!, $currentSbomId: Uuid, $vexStatusId: Uuid, $vexJustificationId: Uuid, $cdxResponseId: Uuid, $note: String, $impact: String, $detail: String, $action: String, $fixedIn: String, $propagateVex: Boolean, $resolutionDate: ISO8601Date, $componentVulnCustomFieldAttributes: [ComponentVulnCustomFieldAttributesInput!]) {
			componentVexBulkUpdate(
				input: {componentVulnIds: $componentVulnIds, currentSbomId: $currentSbomId, vexStatusId: $vexStatusId, vexJustificationId: $vexJustificationId, cdxResponseId: $cdxResponseId, note: $note, impact: $impact, detail: $detail, action: $action, fixedIn: $fixedIn, propagateVex: $propagateVex, resolutionDate: $resolutionDate, componentVulnCustomFieldAttributes: $componentVulnCustomFieldAttributes}
			) {
				componentVulns {
					id
					componentId
					vulnId
					sbomId
					fixedIn
					detail
					impact
					actionStmt
					vexStatus {
						id
						name
					}
					vexJustification {
						id
						name
					}
				}
				errors
			}
		}
	`

	// SbomVulnsQuery fetches vulnerabilities for an SBOM
	SbomVulnsQuery = `
		query GetSbomVulns($sbomId: Uuid!, $first: Int, $after: String, $severity: [String!], $status: [String!], $kev: Boolean, $epss: RangeInput, $search: String) {
			sbom(sbomId: $sbomId) {
				vulns(sbomId: $sbomId, first: $first, after: $after, severity: $severity, status: $status, kev: $kev, epss: $epss, search: $search) {
					nodes {
						id
						componentId
						vulnId
						sbomId
						fixedIn
						fixedVersions
						detail
						impact
						actionStmt
						createdAt
						updatedAt
						component {
							id
							name
							version
							purl
							sbomId
						}
						vuln {
							id
							vulnId
							desc
							sev
							cvssScore
							cvssVector
							source
							publishedAt
							lastModifiedAt
							vulnInfo {
								cveId
								epssScore
								epssPercentile
								kev
								cwes
							}
						}
						vexStatus {
							id
							name
						}
						vexJustification {
							id
							name
						}
						componentVulnCustomFields {
							id
							componentVulnCustomFieldDefinitionId
							value
							vexableId
							vexableType
							createdAt
							updatedAt
							componentVulnCustomFieldDefinition {
								id
								displayName
								fieldType
								internalName
								minValue
								maxValue
								organizationId
							}
						}
					}
					totalCount
					pageInfo {
						hasNextPage
						hasPreviousPage
						startCursor
						endCursor
					}
				}
			}
		}
	`

	// VulnQuery fetches a single vulnerability by internal UUID
	VulnQuery = `
		query GetVuln($id: Uuid!) {
			vuln(id: $id) {
				id
				vulnId
				desc
				sev
				cvssScore
				cvssVector
				source
				publishedAt
				lastModifiedAt
				updatedAt
				vulnInfo {
					id
					cveId
					epssScore
					epssPercentile
					kev
					cwes
					advisories
				}
			}
		}
	`

	// CveLookupQuery fetches vulnerability info by CVE ID
	CveLookupQuery = `
		query CveLookup($vulnId: String!) {
			cveLookup(vulnId: $vulnId) {
				vulnId
				description
				severity
				published
				lastModified
				cvssScore
				cvssVector
				cwes
				advisories
			}
		}
	`

	// ComponentVulnsQuery fetches component vulnerabilities with filters
	ComponentVulnsQuery = `
		query GetComponentVulns($first: Int, $after: String, $severity: [String!], $status: [String!], $kev: Boolean, $epss: RangeInput, $search: String, $componentIds: [Uuid!], $projectIds: [Uuid!], $projectGroupIds: [Uuid!]) {
			componentVulns(first: $first, after: $after, severity: $severity, status: $status, kev: $kev, epss: $epss, search: $search, componentIds: $componentIds, projectIds: $projectIds, projectGroupIds: $projectGroupIds) {
				nodes {
					id
					componentId
					vulnId
					sbomId
					fixedIn
					fixedVersions
					createdAt
					updatedAt
					component {
						id
						name
						version
						purl
						sbomId
					}
					vuln {
						id
						vulnId
						desc
						sev
						cvssScore
						source
						vulnInfo {
							epssScore
							epssPercentile
							kev
						}
					}
					vexStatus {
						id
						name
					}
					componentVulnCustomFields {
						id
						componentVulnCustomFieldDefinitionId
						value
						vexableId
						vexableType
						createdAt
						updatedAt
						componentVulnCustomFieldDefinition {
							id
							displayName
							fieldType
							internalName
							minValue
							maxValue
							organizationId
						}
					}
				}
				totalCount
				pageInfo {
					hasNextPage
					hasPreviousPage
					startCursor
					endCursor
				}
			}
		}
	`

	// PoliciesQuery fetches policies with pagination
	PoliciesQuery = `
		query GetPolicies($first: Int, $after: String, $search: String) {
			policies(first: $first, after: $after, search: $search) {
				nodes {
					id
					name
					description
					isEnabled
					resultType
					createTicket
					updatedAt
				}
				totalCount
				pageInfo {
					hasNextPage
					hasPreviousPage
					startCursor
					endCursor
				}
			}
		}
	`

	// PolicyQuery fetches a single policy by ID with rules
	PolicyQuery = `
		query GetPolicy($id: Uuid!) {
			policy(id: $id) {
				id
				name
				description
				isEnabled
				resultType
				createTicket
				updatedAt
				policyRules {
					id
					name
					subject
					operator
					value
				}
			}
		}
	`

	// PolicyResultsQuery fetches policy evaluation results
	PolicyResultsQuery = `
		query GetPolicyResults($first: Int, $after: String, $policyId: [Uuid!], $sbomId: [Uuid!], $resultType: [String!]) {
			policyResults(first: $first, after: $after, policyId: $policyId, sbomId: $sbomId, resultType: $resultType) {
				nodes {
					id
					policyId
					sbomId
					resultType
					result
					createdAt
					policy {
						id
						name
					}
					sbom {
						id
						projectVersion
						project {
							id
							name
						}
					}
				}
				totalCount
				pageInfo {
					hasNextPage
					hasPreviousPage
					startCursor
					endCursor
				}
			}
		}
	`

	// TicketingStatusQuery fetches Jira configuration and ticketing policy application status.
	TicketingStatusQuery = `
		query GetTicketingStatus($productsFirst: Int, $productsAfter: String, $policiesFirst: Int, $policiesAfter: String, $ticketsFirst: Int, $ticketsAfter: String, $includeTickets: Boolean!, $includeTicketScanCount: Boolean! = false) {
			organization {
				connections {
					nodes {
						id
						enabled
						createdAt
						updatedAt
						connection {
							__typename
							... on JiraConnection {
								id
								url
								userName
								healthCheckStatus
								lastHealthCheckAt
								updatedAt
							}
							... on LinearConnection {
								id
								url
								updatedAt
							}
						}
					}
				}
				projectGroups(first: $productsFirst, after: $productsAfter) {
					nodes {
						id
						name
						enabled
						importedRepository {
							__typename
							... on GithubRepository {
								id
								name
								fullName
								owner
								defaultBranch
								importStatus
								webhookEnabled
							}
							... on BitbucketRepository {
								id
								name
								fullName
								slug
								workspace
								importStatus
								webhookEnabled
							}
							... on GitlabRepository {
								id
								name
								fullPath
								gitlabId
								importStatus
								webhookEnabled
							}
						}
						projects(first: 100) {
							nodes {
								id
								name
								enabled
								externalIssueTrackerSettings {
									id
									provider
									projectKey
									issueType
									assignee
									reporter
									epic
									components
									teamId
									stateId
									enableJiraSync
									lastSyncedAt
									lastSyncStatus
									updatedAt
								}
							}
						}
					}
					totalCount
					pageInfo {
						hasNextPage
						endCursor
					}
				}
			}
			jiraVulnManagementConfig {
				id
				enabled
				provisioningStatus
				provisioningStep
				provisioningErrors
				issueTypeId
				workflowId
				screenId
				updatedAt
			}
			policies(first: $policiesFirst, after: $policiesAfter) {
				nodes {
					id
					name
					isEnabled
					resultType
					createTicket
					policyInclusions {
						projectId
						project {
							id
							name
							projectGroup {
								id
								name
							}
						}
					}
				}
				totalCount
				pageInfo {
					hasNextPage
					endCursor
				}
			}
			componentVulns(first: $ticketsFirst, after: $ticketsAfter) @include(if: $includeTickets) {
				nodes {
					id
					component {
						name
						version
						sbomId
						sbom {
							id
							projectVersion
							project {
								id
								name
								projectGroup {
									id
									name
								}
							}
						}
					}
					vuln {
						id
						vulnId
						sev
					}
					externalIssueTrackerLinks {
						id
						provider
						issueKey
						issueUrl
						createdAt
						updatedAt
					}
				}
				totalCount @include(if: $includeTicketScanCount)
				pageInfo {
					hasNextPage
					endCursor
				}
			}
		}
	`

	// ProductTicketingStatusQuery fetches ticketing status for one product/repository.
	ProductTicketingStatusQuery = `
		query GetProductTicketingStatus($productId: Uuid!, $policiesFirst: Int, $policiesAfter: String, $ticketsFirst: Int, $ticketsAfter: String, $includeTickets: Boolean!, $includeTicketScanCount: Boolean! = false) {
			organization {
				connections {
					nodes {
						id
						enabled
						createdAt
						updatedAt
						connection {
							__typename
							... on JiraConnection {
								id
								url
								userName
								healthCheckStatus
								lastHealthCheckAt
								updatedAt
							}
							... on LinearConnection {
								id
								url
								updatedAt
							}
						}
					}
				}
			}
			jiraVulnManagementConfig {
				id
				enabled
				provisioningStatus
				provisioningStep
				provisioningErrors
				issueTypeId
				workflowId
				screenId
				updatedAt
			}
			projectGroup(id: $productId) {
				id
				name
				enabled
				importedRepository {
					__typename
					... on GithubRepository {
						id
						name
						fullName
						owner
						defaultBranch
						importStatus
						webhookEnabled
					}
					... on BitbucketRepository {
						id
						name
						fullName
						slug
						workspace
						importStatus
						webhookEnabled
					}
					... on GitlabRepository {
						id
						name
						fullPath
						gitlabId
						importStatus
						webhookEnabled
					}
				}
				projects(first: 100) {
					nodes {
						id
						name
						enabled
						externalIssueTrackerSettings {
							id
							provider
							projectKey
							issueType
							assignee
							reporter
							epic
							components
							teamId
							stateId
							enableJiraSync
							lastSyncedAt
							lastSyncStatus
							updatedAt
						}
					}
				}
				componentVulns(first: $ticketsFirst, after: $ticketsAfter) @include(if: $includeTickets) {
					nodes {
						id
						component {
							name
							version
							sbomId
							sbom {
								id
								projectVersion
								project {
									id
									name
									projectGroup {
										id
										name
									}
								}
							}
						}
						vuln {
							id
							vulnId
							sev
						}
						externalIssueTrackerLinks {
							id
							provider
							issueKey
							issueUrl
							createdAt
							updatedAt
						}
					}
					totalCount @include(if: $includeTicketScanCount)
					pageInfo {
						hasNextPage
						endCursor
					}
				}
			}
			policies(first: $policiesFirst, after: $policiesAfter) {
				nodes {
					id
					name
					isEnabled
					resultType
					createTicket
					policyInclusions {
						projectId
						project {
							id
							name
							projectGroup {
								id
								name
							}
						}
					}
				}
				totalCount
				pageInfo {
					hasNextPage
					endCursor
				}
			}
		}
	`

	// DoctorResultsQuery fetches SBOM Doctor findings for a version
	DoctorResultsQuery = `
		query GetDoctorResults($sbomId: Uuid!, $search: String, $componentId: Uuid, $severity: [DoctorSeverityEnum!], $domain: [DoctorDomainEnum!], $checkCode: [String!], $componentName: [String!], $forceRefresh: Boolean, $first: Int, $last: Int, $after: String, $before: String) {
			doctorResults(
				sbomId: $sbomId
				search: $search
				componentId: $componentId
				severity: $severity
				domain: $domain
				checkCode: $checkCode
				componentName: $componentName
				forceRefresh: $forceRefresh
				first: $first
				last: $last
				after: $after
				before: $before
			) {
				totalCount
				pageInfo {
					endCursor
					hasNextPage
					hasPreviousPage
					startCursor
				}
				nodes {
					checkCode
					checkName
					severity
					domain
					componentId
					componentName
					componentVersion
					autoFixable
					findings
				}
			}
		}
	`

	// LicensesQuery fetches licenses with pagination
	LicensesQuery = `
		query GetLicenses($first: Int, $after: String, $status: [String!], $search: String) {
			organization {
				licenses(first: $first, after: $after, status: $status, search: $search) {
					nodes {
						id
						content {
							... on License {
								shortId
								name
							}
							... on LicenseCustom {
								spdxId
								name
							}
						}
						state
						copyLeft
						osiApproved
						fsfLibre
						deprecated
						attribution
						sourceDistribution
						modifications
					}
					totalCount
					pageInfo {
						hasNextPage
						hasPreviousPage
						startCursor
						endCursor
					}
				}
			}
		}
	`

	// SbomDriftQuery compares two SBOMs
	SbomDriftQuery = `
		query GetSbomDrift($sourceSbomId: Uuid!, $targetSbomId: Uuid!) {
			sbom(sbomId: $sourceSbomId) {
				sbomDrift(targetSbomId: $targetSbomId) {
					diffType
					diffTags
					subjectComponentId
					targetComponentId
					subjectComponent {
						id
						name
						version
						purl
					}
					targetComponent {
						id
						name
						version
						purl
					}
				}
			}
		}
	`

	// ComponentVulnCustomFieldDefinitionsQuery fetches custom field definitions for component vulnerabilities.
	ComponentVulnCustomFieldDefinitionsQuery = `
		query ComponentVulnCustomFieldDefinitions($first: Int, $after: String) {
			componentVulnCustomFieldDefinitions(first: $first, after: $after) {
				nodes {
					id
					displayName
					fieldType
					internalName
					minValue
					maxValue
					organizationId
					createdAt
					updatedAt
				}
				totalCount
				pageInfo {
					hasNextPage
					endCursor
				}
			}
		}
	`

	// VexStatusesQuery fetches all VEX statuses
	VexStatusesQuery = `
		query GetVexStatuses {
			vexStatuses {
				id
				name
			}
		}
	`

	// VexJustificationsQuery fetches all VEX justifications
	VexJustificationsQuery = `
		query GetVexJustifications {
			vexJustifications {
				id
				name
			}
		}
	`
)
