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

	"github.com/interlynk-io/lynk-mcp/internal/api"
	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
	"go.uber.org/zap"
)

type lynkClient interface {
	GetOrganization(ctx context.Context) (*api.Organization, error)
	ListLabels(ctx context.Context, input api.ListLabelsInput) (*api.LabelsResult, error)
	ListProducts(ctx context.Context, input api.ListProductsInput) (*api.ProductsResult, error)
	GetProduct(ctx context.Context, id string) (*api.Product, error)
	ListVersions(ctx context.Context, input api.ListVersionsInput) (*api.VersionsResult, error)
	GetVersion(ctx context.Context, id string) (*api.Version, error)
	GetVersionRelations(ctx context.Context, id string, deep bool) (*api.VersionRelations, error)
	SearchVersions(ctx context.Context, input api.VersionSearchInput) (*api.VersionsResult, error)
	DownloadSBOM(ctx context.Context, input api.DownloadSBOMInput) (*api.DownloadSBOMResult, error)
	ListDoctorResults(ctx context.Context, input api.ListDoctorResultsInput) (*api.DoctorResultsResult, error)
	CompareVersions(ctx context.Context, sourceVersionID, targetVersionID string) ([]api.VersionDiff, error)
	ListComponents(ctx context.Context, input api.ListComponentsInput) (*api.ComponentsResult, error)
	GetComponent(ctx context.Context, id, versionID string) (*api.VersionComponent, error)
	UpdateComponent(ctx context.Context, input api.UpdateComponentInput) (*api.UpdateComponentResult, error)
	UpdateComponentSupplier(ctx context.Context, input api.UpdateComponentSupplierInput) (*api.UpdateComponentSupplierResult, error)
	CreateComponentSupportLevel(ctx context.Context, input api.CreateComponentSupportLevelInput) (*api.ComponentSupportLevelResult, error)
	UpdateComponentSupportLevel(ctx context.Context, input api.UpdateComponentSupportLevelInput) (*api.ComponentSupportLevelResult, error)
	ListVersionVulns(ctx context.Context, input api.ListVersionVulnsInput) (*api.ComponentVulnsResult, error)
	GetVuln(ctx context.Context, id, vulnID string) (*api.Vuln, error)
	ListComponentVulnCustomFieldDefinitions(ctx context.Context, input api.ListComponentVulnCustomFieldDefinitionsInput) (*api.ComponentVulnCustomFieldDefinitionsResult, error)
	GetVexStatuses(ctx context.Context) ([]api.VexStatus, error)
	GetVexJustifications(ctx context.Context) ([]api.VexJustification, error)
	UpdateComponentVex(ctx context.Context, input api.UpdateComponentVexInput) (*api.UpdateComponentVexResult, error)
	BulkUpdateComponentVex(ctx context.Context, input api.BulkUpdateComponentVexInput) (*api.BulkUpdateComponentVexResult, error)
	ListComponentVulns(ctx context.Context, input api.ListComponentVulnsInput) (*api.ComponentVulnsResult, error)
	ListSecurityIncidents(ctx context.Context, input api.ListSecurityIncidentsInput) ([]api.SecurityIncident, error)
	GetSecurityIncidentCreationApproval(ctx context.Context, id string) (*api.SecurityIncidentCreationApproval, error)
	ApproveSecurityIncidentCreation(ctx context.Context, incidentID, scanID string) (*api.IncidentCreationResult, error)
	RevokeSecurityIncidentCreation(ctx context.Context, incidentID string) (*api.IncidentCreationResult, error)
	GetSecurityIncidentReviewItems(ctx context.Context, id string) (*api.SecurityIncidentReviewItems, error)
	CloseSecurityIncidentInvestigation(ctx context.Context, input api.CloseSecurityIncidentInvestigationInput) (*api.CloseSecurityIncidentInvestigationResult, error)
	GetSecurityIncident(ctx context.Context, id string) (*api.SecurityIncident, error)
	CreateSecurityIncident(ctx context.Context, input api.CreateSecurityIncidentInput) (*api.CreateSecurityIncidentResult, error)
	UpdateSecurityIncident(ctx context.Context, input api.UpdateSecurityIncidentInput) (*api.SecurityIncidentMutationResult, error)
	GetSecurityIncidentFindings(ctx context.Context, input api.SecurityIncidentFindingsInput) (*api.SecurityIncidentFindingsResult, error)
	RunSecurityIncidentMatchComparison(context.Context, map[string]interface{}) (*api.SecurityIncidentMatchResult, error)
	GetSecurityIncidentMatchComparison(context.Context, string, string, bool) (map[string]interface{}, error)
	ListSecurityIncidentMatchComparisons(context.Context, map[string]interface{}) (map[string]interface{}, error)
	GetSecurityIncidentMatchingApprovals(context.Context, bool) ([]map[string]interface{}, error)
	ApproveSecurityIncidentMatchMethod(context.Context, map[string]interface{}) (*api.SecurityIncidentMatchResult, error)
	RevokeSecurityIncidentMatchMethod(context.Context, map[string]interface{}) (*api.SecurityIncidentMatchResult, error)
	SaveSecurityIncidentVulnerability(context.Context, map[string]interface{}) (*api.SecurityIncidentVulnerabilityResult, error)
	SaveSecurityIncidentRuleRevision(context.Context, map[string]interface{}) (*api.SecurityIncidentVulnerabilityResult, error)
	PublishSecurityIncidentRuleRevision(context.Context, map[string]interface{}) (*api.SecurityIncidentVulnerabilityResult, error)
	AddSecurityIncidentMarkers(ctx context.Context, incidentID string, markers []api.SecurityIncidentMarkerInput) (*api.AddSecurityIncidentMarkersResult, error)
	WithdrawSecurityIncidentMarkers(ctx context.Context, incidentID string, markerIDs []string) (*api.SecurityIncidentMarkersResult, error)
	PublishSecurityIncident(ctx context.Context, id string) (*api.SecurityIncidentMutationResult, error)
	ResolveSecurityIncident(ctx context.Context, id string) (*api.SecurityIncidentMutationResult, error)
	ArchiveSecurityIncident(ctx context.Context, id string) (*api.SecurityIncidentMutationResult, error)
	CreateSecurityIncidentUpdate(ctx context.Context, input api.CreateSecurityIncidentUpdateInput) (*api.CreateSecurityIncidentUpdateResult, error)
	SuppressSecurityIncidentFinding(ctx context.Context, input api.SuppressSecurityIncidentFindingInput) (*api.SuppressSecurityIncidentFindingResult, error)
	RerunSecurityIncidentImpactScan(ctx context.Context, id string) (*api.SecurityIncidentMutationResult, error)
	DryRunSecurityIncidentImpactScan(ctx context.Context, id string) (*api.DryRunSecurityIncidentImpactScanResult, error)
	GetSecurityIncidentDryRunResult(ctx context.Context, input api.SecurityIncidentDryRunResultInput) (*api.SecurityIncidentDryRunResult, error)
	ListPolicies(ctx context.Context, input api.ListPoliciesInput) (*api.PoliciesResult, error)
	GetPolicy(ctx context.Context, id string) (*api.Policy, error)
	ListPolicyResults(ctx context.Context, input api.ListPolicyResultsInput) (*api.PolicyResultsResult, error)
	GetTicketingStatus(ctx context.Context, input api.TicketingStatusInput) (*api.TicketingStatus, error)
	ListLicenses(ctx context.Context, input api.ListLicensesInput) (*api.LicensesResult, error)
	GetEnvironment(ctx context.Context, id string) (*api.Environment, error)
}

// Server is the MCP server for Lynk API
type Server struct {
	client lynkClient
	logger *zap.Logger
	mcp    *server.MCPServer
}

// NewServer creates a new MCP server
func NewServer(client *api.Client, logger *zap.Logger) *Server {
	s := &Server{
		client: client,
		logger: logger,
	}

	// Create MCP server
	mcpServer := server.NewMCPServer(
		"lynk-version",
		"1.0.0",
		server.WithToolCapabilities(true),
		server.WithResourceCapabilities(true, false),
	)

	s.mcp = mcpServer
	s.registerTools()
	s.registerResources()

	return s
}

// Serve starts the MCP server in stdio mode
func (s *Server) Serve() error {
	return server.ServeStdio(s.mcp)
}

// registerTools registers all MCP tools
func (s *Server) registerTools() {
	// Organization tools
	s.mcp.AddTool(mcp.NewTool("get_organization",
		mcp.WithDescription("Get current organization information including metrics"),
	), s.handleGetOrganization)

	s.mcp.AddTool(mcp.NewTool("list_labels",
		mcp.WithDescription("List organization labels that can be used to filter products"),
		mcp.WithString("search", mcp.Description("Search term to filter labels by name")),
		mcp.WithNumber("limit", mcp.Description("Maximum number of results to return (default: 50)")),
		mcp.WithString("after", mcp.Description("Cursor for the next page")),
	), s.handleListLabels)

	// Product tools
	s.mcp.AddTool(mcp.NewTool("list_products",
		mcp.WithDescription("List all products in the organization"),
		mcp.WithString("search", mcp.Description("Search term to filter by name")),
		mcp.WithArray("label_ids", mcp.Description("Filter products by one or more label UUIDs"), mcp.WithStringItems()),
		mcp.WithNumber("limit", mcp.Description("Maximum number of results to return (default: 20)")),
		mcp.WithString("after", mcp.Description("Cursor for the next page")),
	), s.handleListProducts)

	s.mcp.AddTool(mcp.NewTool("get_product",
		mcp.WithDescription("Get details of a specific product including its environments"),
		mcp.WithString("id", mcp.Required(), mcp.Description("The UUID of the product")),
	), s.handleGetProduct)

	// Environment tools
	s.mcp.AddTool(mcp.NewTool("list_environments",
		mcp.WithDescription("List environments within a product"),
		mcp.WithString("product_id", mcp.Required(), mcp.Description("The UUID of the product")),
		mcp.WithString("search", mcp.Description("Search term to filter by name")),
	), s.handleListEnvironments)

	s.mcp.AddTool(mcp.NewTool("get_environment",
		mcp.WithDescription("Get details of a specific environment, including its latest version with component and vulnerability stats"),
		mcp.WithString("id", mcp.Required(), mcp.Description("The UUID of the environment")),
	), s.handleGetEnvironment)

	// Version tools
	s.mcp.AddTool(mcp.NewTool("list_versions",
		mcp.WithDescription("List versions in an environment, newest first by default. Use limit=1 to get the latest version with its stats. Page through long histories with after/endCursor instead of a large limit."),
		mcp.WithString("environment_id", mcp.Required(), mcp.Description("The UUID of the environment")),
		mcp.WithString("lifecycle", mcp.Description("Filter by lifecycle stage (e.g., released, development)")),
		mcp.WithString("sort_by", mcp.Description("Sort field: created_at (default), updated_at, or version")),
		mcp.WithString("sort_order", mcp.Description("Sort direction: desc (default) or asc")),
		mcp.WithNumber("limit", mcp.Description("Maximum number of results to return (default: 20, max: 100)")),
		mcp.WithString("after", mcp.Description("Cursor for the next page. Pass endCursor from the previous call and keep sort_by and sort_order the same.")),
	), s.handleListVersions)

	s.mcp.AddTool(mcp.NewTool("get_version",
		mcp.WithDescription("Get details of a specific version including statistics"),
		mcp.WithString("id", mcp.Required(), mcp.Description("The UUID of the version")),
		mcp.WithBoolean("include_component_vuln_summary", mcp.Description("Include per-component vulnerability summary from component stats")),
		mcp.WithNumber("component_summary_limit", mcp.Description("Maximum number of component summaries to return when included (default: 100)")),
	), s.handleGetVersion)

	s.mcp.AddTool(mcp.NewTool("get_version_relations",
		mcp.WithDescription("List the parent and child versions of a version. A parent is a version that includes this one as a part; a child is a part of this version. Use it to find the right current_version_id for a parent-level VEX update with update_component_vex or bulk_update_component_vex, and to see which child versions roll up into a parent's vulnerability counts."),
		mcp.WithString("version_id", mcp.Required(), mcp.Description("The UUID of the version")),
		mcp.WithBoolean("deep", mcp.Description("Return all descendants as children instead of only direct children (default: false). Parents always include all ancestors.")),
	), s.handleGetVersionRelations)

	s.mcp.AddTool(mcp.NewTool("find_version",
		mcp.WithDescription("Find versions by exact version string with optional product and environment name disambiguation"),
		mcp.WithString("version", mcp.Required(), mcp.Description("Exact version string to find")),
		mcp.WithString("product_name", mcp.Description("Optional exact product/repository name to disambiguate")),
		mcp.WithString("environment_name", mcp.Description("Optional exact environment/project name to disambiguate")),
		mcp.WithNumber("limit", mcp.Description("Maximum number of candidate versions to inspect (default: 50)")),
	), s.handleFindVersion)

	s.mcp.AddTool(mcp.NewTool("download_sbom",
		mcp.WithDescription("Download an SBOM with configurable format/options. Provide version_id directly, or product_name/product_id plus optional environment to download the latest matching version."),
		mcp.WithString("version_id", mcp.Description("The UUID of the version/SBOM to download. If omitted, product lookup is used.")),
		mcp.WithString("product_id", mcp.Description("Product/repository UUID for latest-version lookup")),
		mcp.WithString("product_name", mcp.Description("Exact product/repository name for latest-version lookup")),
		mcp.WithString("environment_id", mcp.Description("Environment/project UUID for latest-version lookup")),
		mcp.WithString("environment_name", mcp.Description("Exact environment/project name for latest-version lookup. Defaults to production when present.")),
		mcp.WithString("version", mcp.Description("Optional exact version string; omitted means latest version in the environment")),
		mcp.WithString("spec", mcp.Description("SBOM spec: CycloneDX or SPDX")),
		mcp.WithString("spec_version", mcp.Description("SBOM spec version, e.g. 1.6 or 2.3")),
		mcp.WithBoolean("include_vulns", mcp.Description("Include vulnerabilities in the SBOM")),
		mcp.WithBoolean("include_files", mcp.Description("Include file artifacts in the export")),
		mcp.WithBoolean("lite", mcp.Description("Generate a lite SBOM")),
		mcp.WithBoolean("dont_package_sbom", mcp.Description("Return raw content instead of base64-packaged content")),
		mcp.WithBoolean("original", mcp.Description("Download the original uploaded SBOM")),
		mcp.WithBoolean("exclude_parts", mcp.Description("Exclude parts from the export")),
		mcp.WithBoolean("include_support_status", mcp.Description("Include support status in the export")),
		mcp.WithBoolean("support_level_only", mcp.Description("Download support-level CSV instead of an SBOM")),
		mcp.WithBoolean("redact_internal_components", mcp.Description("Redact internal components")),
		mcp.WithString("tlp_classification_override", mcp.Description("Override TLP classification: CLEAR, GREEN, AMBER, AMBER_AND_STRICT, or RED")),
		mcp.WithArray("require_completed", mcp.Description("Processing stages that must be finished before content is returned: AUTOMATION, VULN_SCAN, POLICY_SCAN"), mcp.WithStringItems()),
		mcp.WithNumber("latest_version_limit", mcp.Description("Maximum versions to inspect when resolving latest (default: 100)")),
		mcp.WithBoolean("include_content", mcp.Description("Include download content in the response (default: true)")),
	), s.handleDownloadSBOM)

	s.mcp.AddTool(mcp.NewTool("list_doctor_results",
		mcp.WithDescription("List SBOM Doctor findings for a version"),
		mcp.WithString("version_id", mcp.Required(), mcp.Description("The UUID of the version")),
		mcp.WithString("search", mcp.Description("Case-insensitive substring search on component name")),
		mcp.WithString("component_id", mcp.Description("Filter to a single component UUID")),
		mcp.WithArray("severity", mcp.Description("Filter by Doctor severity"), mcp.WithStringItems()),
		mcp.WithArray("domain", mcp.Description("Filter by Doctor domain"), mcp.WithStringItems()),
		mcp.WithArray("check_code", mcp.Description("Filter by Doctor check code"), mcp.WithStringItems()),
		mcp.WithArray("component_name", mcp.Description("Filter by exact component name"), mcp.WithStringItems()),
		mcp.WithBoolean("force_refresh", mcp.Description("Bypass Doctor cache")),
		mcp.WithNumber("limit", mcp.Description("Maximum number of results to return (default: 25, max: 25)")),
		mcp.WithString("after", mcp.Description("Cursor for the next page")),
		mcp.WithNumber("last", mcp.Description("Maximum number of previous-page results to return (max: 25)")),
		mcp.WithString("before", mcp.Description("Cursor for the previous page")),
	), s.handleListDoctorResults)

	s.mcp.AddTool(mcp.NewTool("compare_versions",
		mcp.WithDescription("Compare two versions and show the differences (drift analysis)"),
		mcp.WithString("source_version_id", mcp.Required(), mcp.Description("The UUID of the source version")),
		mcp.WithString("target_version_id", mcp.Required(), mcp.Description("The UUID of the target version to compare against")),
	), s.handleCompareVersions)

	// Component tools
	s.mcp.AddTool(mcp.NewTool("list_components",
		mcp.WithDescription("List components in a version"),
		mcp.WithString("version_id", mcp.Required(), mcp.Description("The UUID of the version")),
		mcp.WithString("search", mcp.Description("Search term to filter components")),
		mcp.WithString("kind", mcp.Description("Filter by component kind (e.g., library, application)")),
		mcp.WithBoolean("direct", mcp.Description("Filter to direct dependencies only")),
		mcp.WithNumber("limit", mcp.Description("Maximum number of results to return (default: 50, max: 100)")),
		mcp.WithString("after", mcp.Description("Cursor for the next page. Pass endCursor from the previous call and keep filters the same.")),
	), s.handleListComponents)

	s.mcp.AddTool(mcp.NewTool("get_component",
		mcp.WithDescription("Get details of a specific component"),
		mcp.WithString("id", mcp.Required(), mcp.Description("The UUID of the component")),
		mcp.WithString("version_id", mcp.Required(), mcp.Description("The UUID of the version containing the component")),
	), s.handleGetComponent)

	s.mcp.AddTool(mcp.NewTool("update_component",
		mcp.WithDescription("Destructively update component metadata. Requires confirm=true. Fetch the component first and only pass fields that should change."),
		mcp.WithString("id", mcp.Required(), mcp.Description("The UUID of the component to update")),
		mcp.WithString("version_id", mcp.Required(), mcp.Description("The UUID of the version/SBOM containing the component")),
		mcp.WithBoolean("confirm", mcp.Required(), mcp.Description("Must be true to perform this destructive update")),
		mcp.WithString("kind", mcp.Description("Component kind")),
		mcp.WithString("name", mcp.Description("Component name")),
		mcp.WithString("description", mcp.Description("Component description")),
		mcp.WithString("copyright", mcp.Description("Component copyright")),
		mcp.WithString("version", mcp.Description("Component version")),
		mcp.WithString("group", mcp.Description("Component group")),
		mcp.WithObject("licenses", mcp.Description("License input object"), mcp.Properties(map[string]interface{}{
			"licensesExp": map[string]interface{}{"type": "string", "description": "SPDX license expression"},
		})),
		mcp.WithString("licenses_exp", mcp.Description("Convenience SPDX license expression; ignored if licenses is provided")),
		mcp.WithArray("cpes", mcp.Description("Component CPEs"), mcp.WithStringItems()),
		mcp.WithString("purl", mcp.Description("Component package URL")),
		mcp.WithBoolean("primary", mcp.Description("Whether this is the primary component")),
		mcp.WithBoolean("internal", mcp.Description("Whether this component is internal")),
		mcp.WithBoolean("generate_unique_id", mcp.Description("Generate a new component unique ID")),
		mcp.WithString("scope", mcp.Description("Component scope")),
		mcp.WithString("notice", mcp.Description("Component notice")),
		mcp.WithArray("checksums", mcp.Description("Checksum objects with alg and content"), mcp.Items(map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"alg":     map[string]interface{}{"type": "string"},
				"content": map[string]interface{}{"type": "string"},
			},
			"required": []string{"alg", "content"},
		})),
		mcp.WithArray("external_urls", mcp.Description("External URL objects with name and url"), mcp.Items(map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"name": map[string]interface{}{"type": "string"},
				"url":  map[string]interface{}{"type": "string"},
			},
		})),
	), s.handleUpdateComponent)

	s.mcp.AddTool(mcp.NewTool("update_component_supplier",
		mcp.WithDescription("Destructively update a component supplier. Requires confirm=true. Only pass fields that should change."),
		mcp.WithString("id", mcp.Required(), mcp.Description("The UUID of the component supplier to update")),
		mcp.WithBoolean("confirm", mcp.Required(), mcp.Description("Must be true to perform this destructive update")),
		mcp.WithString("name", mcp.Description("Supplier name")),
		mcp.WithString("url", mcp.Description("Supplier URL")),
		mcp.WithString("contact_name", mcp.Description("Supplier contact name")),
		mcp.WithString("contact_email", mcp.Description("Supplier contact email")),
	), s.handleUpdateComponentSupplier)

	s.mcp.AddTool(mcp.NewTool("create_component_support_level",
		mcp.WithDescription("Create the support level record for a component that has none. Requires confirm=true. Fails if the component already has one; use update_component_support_level instead. Manual entries are not overwritten by the support analysis job unless retain_manual_override_for is a positive number of days that has elapsed."),
		mcp.WithString("component_id", mcp.Required(), mcp.Description("The UUID of the component")),
		mcp.WithBoolean("confirm", mcp.Required(), mcp.Description("Must be true to perform this write")),
		mcp.WithString("level", mcp.Description("Support level: unspecified, actively_maintained, actively_maintained_third_party, no_longer_maintained, abandoned")),
		mcp.WithString("end_date", mcp.Description("End-of-support date, ISO 8601 (for example 2027-01-31T00:00:00Z). Cleared by the API for unspecified and abandoned")),
		mcp.WithString("notes", mcp.Description("Notes")),
		mcp.WithNumber("retain_manual_override_for", mcp.Description("Days to protect this manual entry from the support analysis job; 0 means never overwritten. Forced to 0 for no_longer_maintained")),
		mcp.WithString("supplier_description", mcp.Description("Third-party maintainer description; only kept for actively_maintained_third_party")),
	), s.handleCreateComponentSupportLevel)

	s.mcp.AddTool(mcp.NewTool("update_component_support_level",
		mcp.WithDescription("Destructively update a component support level record. Requires confirm=true. Only pass fields that should change. The id is the support level record id, returned by create_component_support_level."),
		mcp.WithString("id", mcp.Required(), mcp.Description("The UUID of the component support level record")),
		mcp.WithBoolean("confirm", mcp.Required(), mcp.Description("Must be true to perform this destructive update")),
		mcp.WithString("level", mcp.Description("Support level: unspecified, actively_maintained, actively_maintained_third_party, no_longer_maintained, abandoned")),
		mcp.WithString("end_date", mcp.Description("End-of-support date, ISO 8601 (for example 2027-01-31T00:00:00Z). Cleared by the API for unspecified and abandoned")),
		mcp.WithString("notes", mcp.Description("Notes")),
		mcp.WithNumber("retain_manual_override_for", mcp.Description("Days to protect this manual entry from the support analysis job; 0 means never overwritten. Forced to 0 for no_longer_maintained")),
		mcp.WithString("supplier_description", mcp.Description("Third-party maintainer description; only kept for actively_maintained_third_party")),
	), s.handleUpdateComponentSupportLevel)

	// Vulnerability tools
	s.mcp.AddTool(mcp.NewTool("list_vulnerabilities",
		mcp.WithDescription("List vulnerabilities in a version with optional filters"),
		mcp.WithString("version_id", mcp.Required(), mcp.Description("The UUID of the version")),
		mcp.WithString("component_id", mcp.Description("Filter to a single component UUID")),
		mcp.WithString("purl", mcp.Description("Exact component package URL to filter by")),
		mcp.WithString("severity", mcp.Description("Filter by severity (critical, high, medium, low)")),
		mcp.WithString("vex_status", mcp.Description("Filter by VEX status (e.g., affected, not_affected, fixed)")),
		mcp.WithBoolean("kev", mcp.Description("Filter to only KEV (Known Exploited Vulnerabilities)")),
		mcp.WithNumber("epss_min", mcp.Description("Filter by minimum EPSS score, e.g. 0.05 for 5%")),
		mcp.WithNumber("epss_max", mcp.Description("Filter by maximum EPSS score")),
		mcp.WithNumber("cvss_min", mcp.Description("Filter by minimum CVSS score")),
		mcp.WithNumber("cvss_max", mcp.Description("Filter by maximum CVSS score")),
		mcp.WithString("match_mode", mcp.Description("How to combine filters: all (default) or any")),
		mcp.WithBoolean("exceptional", mcp.Description("Shortcut for match_mode=any with cvss_min=9.0, epss_min=0.05, or kev=true")),
		mcp.WithString("search", mcp.Description("Search term to filter vulnerabilities")),
		mcp.WithNumber("limit", mcp.Description("Maximum number of results to return (default: 50)")),
		mcp.WithString("after", mcp.Description("Cursor for the next page")),
	), s.handleListVulnerabilities)

	s.mcp.AddTool(mcp.NewTool("get_vulnerability",
		mcp.WithDescription("Get details of a specific vulnerability"),
		mcp.WithString("vuln_id", mcp.Required(), mcp.Description("The CVE ID (e.g., CVE-2021-44228) or UUID")),
	), s.handleGetVulnerability)

	s.mcp.AddTool(mcp.NewTool("list_vex_statuses",
		mcp.WithDescription("List VEX statuses with UUIDs for CVE triage"),
	), s.handleListVexStatuses)

	s.mcp.AddTool(mcp.NewTool("list_vex_justifications",
		mcp.WithDescription("List VEX justifications with UUIDs for CVE triage"),
	), s.handleListVexJustifications)

	s.mcp.AddTool(mcp.NewTool("list_component_vuln_custom_field_definitions",
		mcp.WithDescription("List component vulnerability custom field definitions with UUIDs for VEX updates"),
		mcp.WithNumber("limit", mcp.Description("Maximum number of results to return (default: 50)")),
		mcp.WithString("after", mcp.Description("Cursor for the next page")),
	), s.handleListComponentVulnCustomFieldDefinitions)

	s.mcp.AddTool(mcp.NewTool("update_component_vex",
		mcp.WithDescription("Destructively update VEX data for a component vulnerability. Requires confirm=true. Only pass fields that should change. Status and justification may be supplied by UUID or by name. A direct write changes the vulnerability's own status; it applies when current_version_id is the version that owns the vulnerability. A parent write sets the status as seen from a parent version only and leaves the owner's status unchanged; it applies when current_version_id is an ancestor of the owner (a version that includes the owner as a part). The tool works out which applies and reports dispositionScope (direct or parent); on a parent write, id stays the requested vulnerability id and dispositionId is the parent-level record id. A version that cannot see the vulnerability is refused with no change; this also happens for a retracted vulnerability that has no VEX status yet. Use get_version_relations to find parent and child versions."),
		mcp.WithString("component_vuln_id", mcp.Required(), mcp.Description("The UUID of the component vulnerability to update")),
		mcp.WithString("current_version_id", mcp.Required(), mcp.Description("The UUID of the version to apply the status in. Use the owning version for a direct write, or a parent (ancestor) version for a parent write")),
		mcp.WithBoolean("confirm", mcp.Required(), mcp.Description("Must be true to perform this destructive update")),
		mcp.WithString("vex_status_id", mcp.Description("VEX status UUID")),
		mcp.WithString("vex_status", mcp.Description("VEX status name (e.g., affected, not_affected, fixed); resolved to UUID automatically")),
		mcp.WithString("vex_justification_id", mcp.Description("VEX justification UUID")),
		mcp.WithString("vex_justification", mcp.Description("VEX justification name (e.g., vulnerable_code_not_present); resolved to UUID automatically")),
		mcp.WithString("cdx_response_id", mcp.Description("CycloneDX response UUID")),
		mcp.WithString("note", mcp.Description("VEX note")),
		mcp.WithString("impact", mcp.Description("Impact statement")),
		mcp.WithString("detail", mcp.Description("Detail statement")),
		mcp.WithString("action", mcp.Description("Action statement")),
		mcp.WithString("fixed_in", mcp.Description("Fixed-in value")),
		mcp.WithBoolean("propagate_vex", mcp.Description("Propagate VEX to upstream")),
		mcp.WithString("resolution_date", mcp.Description("Resolution date in YYYY-MM-DD format")),
		mcp.WithArray("component_vuln_custom_field_attributes", mcp.Description("Custom field attribute objects"), mcp.Items(map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"id":                                   map[string]interface{}{"type": "string"},
				"componentVulnCustomFieldDefinitionId": map[string]interface{}{"type": "string"},
				"value":                                map[string]interface{}{"type": "string"},
				"_destroy":                             map[string]interface{}{"type": "boolean"},
			},
		})),
	), s.handleUpdateComponentVex)

	s.mcp.AddTool(mcp.NewTool("bulk_update_component_vex",
		mcp.WithDescription("Destructively update VEX data for multiple component vulnerabilities with one shared update payload. Requires confirm=true. Status and justification may be supplied by UUID or by name. With current_version_id, each vulnerability is handled on its own: a direct write changes its own status when current_version_id is the version that owns it, and a parent write sets the status as seen from a parent (ancestor) version only and leaves the owner's status unchanged. Each updated item reports dispositionScope (direct or parent). For a parent write the API returns the owner's record, so that item omits the owner's status and other fields; read the parent-level status with list_vulnerabilities on the parent version. A vulnerability that current_version_id cannot see (wrong ID, retracted with no VEX status yet, or an unrelated version) is left out and reported as failed; the rest are still sent, and they are applied as one batch, so an API error applies to all of them. Without current_version_id every item is a direct write. Use get_version_relations to find parent and child versions."),
		mcp.WithArray("component_vuln_ids", mcp.Required(), mcp.Description("Component vulnerability UUIDs to update"), mcp.WithStringItems()),
		mcp.WithBoolean("confirm", mcp.Required(), mcp.Description("Must be true to perform this destructive update")),
		mcp.WithString("current_version_id", mcp.Description("Optional UUID of the version to apply the status in. Use the owning version for direct writes, or a parent (ancestor) version for parent writes. Omit for direct writes on each vulnerability's own version")),
		mcp.WithString("vex_status_id", mcp.Description("VEX status UUID")),
		mcp.WithString("vex_status", mcp.Description("VEX status name (e.g., affected, not_affected, fixed); resolved to UUID automatically")),
		mcp.WithString("vex_justification_id", mcp.Description("VEX justification UUID")),
		mcp.WithString("vex_justification", mcp.Description("VEX justification name (e.g., vulnerable_code_not_present); resolved to UUID automatically")),
		mcp.WithString("cdx_response_id", mcp.Description("CycloneDX response UUID")),
		mcp.WithString("note", mcp.Description("VEX note")),
		mcp.WithString("impact", mcp.Description("Impact statement")),
		mcp.WithString("detail", mcp.Description("Detail statement")),
		mcp.WithString("action", mcp.Description("Action statement")),
		mcp.WithString("fixed_in", mcp.Description("Fixed-in value")),
		mcp.WithBoolean("propagate_vex", mcp.Description("Propagate VEX to upstream")),
		mcp.WithString("resolution_date", mcp.Description("Resolution date in YYYY-MM-DD format")),
		mcp.WithArray("component_vuln_custom_field_attributes", mcp.Description("Custom field attribute objects"), mcp.Items(map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"id":                                   map[string]interface{}{"type": "string"},
				"componentVulnCustomFieldDefinitionId": map[string]interface{}{"type": "string"},
				"value":                                map[string]interface{}{"type": "string"},
				"_destroy":                             map[string]interface{}{"type": "boolean"},
			},
		})),
	), s.handleBulkUpdateComponentVex)

	s.mcp.AddTool(mcp.NewTool("search_vulnerabilities",
		mcp.WithDescription("Search vulnerabilities across all products"),
		mcp.WithString("search", mcp.Description("Search term (CVE ID, component name, etc.)")),
		mcp.WithString("component_id", mcp.Description("Filter to a single component UUID")),
		mcp.WithArray("component_ids", mcp.Description("Filter to one or more component UUIDs"), mcp.WithStringItems()),
		mcp.WithString("purl", mcp.Description("Exact component package URL to filter by")),
		mcp.WithString("product_id", mcp.Description("Filter by product/repository UUID")),
		mcp.WithString("environment_id", mcp.Description("Filter by environment/project UUID")),
		mcp.WithString("severity", mcp.Description("Filter by severity")),
		mcp.WithBoolean("kev", mcp.Description("Filter to only KEV")),
		mcp.WithNumber("epss_min", mcp.Description("Filter by minimum EPSS score, e.g. 0.05 for 5%")),
		mcp.WithNumber("epss_max", mcp.Description("Filter by maximum EPSS score")),
		mcp.WithNumber("cvss_min", mcp.Description("Filter by minimum CVSS score")),
		mcp.WithNumber("cvss_max", mcp.Description("Filter by maximum CVSS score")),
		mcp.WithString("match_mode", mcp.Description("How to combine filters: all (default) or any")),
		mcp.WithBoolean("exceptional", mcp.Description("Shortcut for match_mode=any with cvss_min=9.0, epss_min=0.05, or kev=true")),
		mcp.WithNumber("limit", mcp.Description("Maximum number of results to return (default: 50)")),
		mcp.WithString("after", mcp.Description("Cursor for the next page")),
	), s.handleSearchVulnerabilities)

	s.registerSecurityIncidentVulnerabilityTools()
	s.registerSecurityIncidentMatchingTools()

	// Security incident tools
	s.mcp.AddTool(mcp.NewTool("list_security_incidents",
		mcp.WithDescription("List supply-chain security incidents visible to the current organization"),
		mcp.WithArray("status", mcp.Description("Filter by incident status: draft, active, resolved, archived"), mcp.WithStringItems()),
	), s.handleListSecurityIncidents)

	s.mcp.AddTool(mcp.NewTool("get_security_incident",
		mcp.WithDescription("Get a supply-chain security incident by ID, including coverageSummary, markers and current organization impact state. Operators also receive vulnerabilities, rule revision history and creationGate; customer reads retain the API empty/null values. latestRevision may already be published. Marker links reflect latest membership; evaluability uses published rule context"),
		mcp.WithString("id", mcp.Required(), mcp.Description("The UUID of the security incident")),
	), s.handleGetSecurityIncident)

	s.mcp.AddTool(mcp.NewTool("create_security_incident",
		mcp.WithDescription("Create a draft supply-chain security incident. Requires operator organization permissions and confirm=true."),
		mcp.WithBoolean("confirm", mcp.Required(), mcp.Description("Must be true to create the incident")),
		mcp.WithString("title", mcp.Required(), mcp.Description("Incident title")),
		mcp.WithString("severity", mcp.Required(), mcp.Description("Incident severity: critical, high, medium, low, unknown")),
		mcp.WithString("confidence", mcp.Description("Incident confidence: confirmed, likely, investigating")),
		mcp.WithString("summary", mcp.Description("Incident summary")),
		mcp.WithString("recommended_actions", mcp.Description("Markdown recommended actions")),
		mcp.WithString("source_urls", mcp.Description("Markdown source URLs")),
		mcp.WithString("first_seen_at", mcp.Description("First seen as an RFC 3339 (ISO 8601) date-time or YYYY-MM-DD at midnight UTC. Omit to use the server default.")),
	), s.handleCreateSecurityIncident)

	s.mcp.AddTool(mcp.NewTool("update_security_incident",
		mcp.WithDescription("Update editable fields on a supply-chain security incident. Requires operator organization permissions and confirm=true."),
		mcp.WithBoolean("confirm", mcp.Required(), mcp.Description("Must be true to update the incident")),
		mcp.WithString("id", mcp.Required(), mcp.Description("The UUID of the security incident")),
		mcp.WithString("title", mcp.Description("Incident title")),
		mcp.WithString("severity", mcp.Description("Incident severity: critical, high, medium, low, unknown")),
		mcp.WithString("confidence", mcp.Description("Incident confidence: confirmed, likely, investigating")),
		mcp.WithString("summary", mcp.Description("Incident summary")),
		mcp.WithString("recommended_actions", mcp.Description("Markdown recommended actions")),
		mcp.WithString("source_urls", mcp.Description("Markdown source URLs")),
		mcp.WithString("first_seen_at", mcp.Description("First seen as an RFC 3339 (ISO 8601) date-time or YYYY-MM-DD at midnight UTC. Omit to leave it unchanged.")),
	), s.handleUpdateSecurityIncident)

	s.mcp.AddTool(mcp.NewTool("add_security_incident_markers",
		mcp.WithDescription("Add incident markers with operator manage permission and confirm=true; active/resolved incidents queue impact scanning. Use preview_security_incident_draft_marker for CPE and range previews; live and dry-run scans evaluate CPE and range markers only after their match method is approved. Approving a match method switches live matching for that method and queues rescans. Until exact PURL matching is approved, the API rejects a second active marker in the same incident that differs only by distro or by case on case-sensitive package types. When supplying purl or version_range, follow the field descriptions and use the returned normalized values. Parsing, validation and evaluation stay in lynk-api. evaluable is marker validity in published rule context, not evidence of artifact applicability or completed dry-run review."),
		mcp.WithBoolean("confirm", mcp.Required(), mcp.Description("Must be true to add markers")),
		mcp.WithString("security_incident_id", mcp.Required(), mcp.Description("The UUID of the security incident")),
		mcp.WithArray("markers", mcp.Required(), mcp.Description("Marker objects with marker_type and cpe/purl/version_range/component_name/component_version/github_url, optional rule_refs to existing incident rules and exact artifact_identifier. An unknown reference returns unknown_rule_ref and rolls back the batch"), mcp.Items(map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"marker_type":         map[string]interface{}{"type": "string"},
				"version_range":       map[string]interface{}{"type": "string", "description": `For a CPE with wildcard version *, use only vers:intdot/ with dotted integers, for example vers:intdot/>=3.0.0|<3.0.16. Native deb/rpm/apk versions, Go v prefixes, letter suffixes and prereleases are unsupported for CPE ranges. CPE release scope comes from conditions.distros on the linked revision. For Debian binary-package ranges use marker_type component_identity with a versionless pkg:deb PURL, for example purl: pkg:deb/debian/openssl?distro=bookworm and version_range: vers:deb/>=1.0|!=1.2-3|<1.4-2. Preserve supplied text, including empty text for server validation; omit when unused. Bare versions are exact; >/>= and </<= bound intervals, != excludes, and | separates constraints. List constraints in ascending Debian version order with alternating bounds; disjoint intervals: vers:deb/>=1|<2|>=3|<4. Whitespace, leading =, empty tokens, duplicate/equal Debian versions and unordered constraints are rejected, not repaired. * must stand alone. Percent escapes decode once and reads return decoded canonical text. Only Debian PURL ranges are supported. Non-Debian package types return unsupported_version_ecosystem:<type>. Versioned PURLs and complete name/version pairs are rejected. Ordering uses native Debian epoch/upstream/revision semantics. Debian release scope comes from the marker's distro qualifier: bookworm and debian-12 normalize together. Other distros require an exactly matching release identifier containing a number, such as ubuntu-22.04; arbitrary codenames such as jammy return range_release_unresolved. Rule conditions.distros compares exact spellings. A concrete arch can be authored but requires a published linked rule for evaluability. running_on_unsupported: one match evaluates one installed component; record cross-component platform dependencies in coverage limits. Broad means no distro release constraint or an interval with no upper bound, including * and exclusion-only ranges; release-scoped exact-only ranges are not broad. For a broad range, run preview_security_incident_draft_marker and read its report before passing range_dry_run_reviewed: true. Unlinked broad ranges evaluate unknown with broad_range_unreviewed. Missing/wildcard/unparseable installed versions and unresolved releases stay unknown, without string-order fallback or automatic creation. Parsing and evaluation stay in lynk-api.`},
				"purl":                map[string]interface{}{"type": "string", "description": "Valid package URL without a subpath. Qualifiers must survive normalization: use %2B for a literal + in a qualifier value and omit empty or duplicate qualifiers. Omit namespaces for bitnami, cargo, chrome-extension, nuget, oci, otp, pub and pypi. Use the returned purl as the saved value."},
				"cpe":                 map[string]interface{}{"type": "string", "description": `Preview unsaved CPEs with preview_security_incident_draft_marker. Live and dry-run scans require separate approvals for exact CPE and CPE range matching. CPE 2.3 formatted string, for example cpe:2.3:a:vendor:product:1.2.3:*:*:*:*:*:*:*. Use marker_type component_identity and a concrete part (a, o or h), vendor and product. Exact CPE requires a concrete version. With version_range use * as the version, for example cpe:2.3:a:vendor:product:*:*:*:*:*:*:*:*. CPE cannot share a marker with PURL or a complete component name and version. Whole-field * means ANY; - means NA; neither is an exact version. Comparison is case-insensitive. Escape literal colons as \: and literal wildcards as \* and \?. CPE 2.2 URIs are unsupported. Preserve text and backslashes; omit when unused. Validation stays in the API. For exact CPE, only the first CPE is matched by vendor and product. Later CPEs require exact spelling. A CPE range can evaluate a later related CPE.`},
				"component_name":      map[string]interface{}{"type": "string"},
				"component_version":   map[string]interface{}{"type": "string"},
				"github_url":          map[string]interface{}{"type": "string"},
				"artifact_identifier": map[string]interface{}{"type": "string", "description": "Exact artifact text, including significant whitespace; omit for a blank field"},
				"rule_refs": map[string]interface{}{"type": "array", "items": map[string]interface{}{"type": "object", "properties": map[string]interface{}{
					"vulnerability_stable_identifier": map[string]interface{}{"type": "string"}, "rule_key": map[string]interface{}{"type": "string"},
				}, "required": []string{"vulnerability_stable_identifier", "rule_key"}}},
			},
			"required": []string{"marker_type"},
		})),
	), s.handleAddSecurityIncidentMarkers)

	s.mcp.AddTool(mcp.NewTool("withdraw_security_incident_markers",
		mcp.WithDescription("Withdraw active markers from a security incident and resolve related active findings. Requires confirm=true."),
		mcp.WithBoolean("confirm", mcp.Required(), mcp.Description("Must be true to withdraw markers")),
		mcp.WithString("security_incident_id", mcp.Required(), mcp.Description("The UUID of the security incident")),
		mcp.WithArray("marker_ids", mcp.Required(), mcp.Description("Marker UUIDs to withdraw"), mcp.WithStringItems()),
	), s.handleWithdrawSecurityIncidentMarkers)

	s.mcp.AddTool(mcp.NewTool("publish_security_incident",
		mcp.WithDescription("Publish a draft security incident and queue the initial impact scan. Requires confirm=true."),
		mcp.WithBoolean("confirm", mcp.Required(), mcp.Description("Must be true to publish the incident")),
		mcp.WithString("id", mcp.Required(), mcp.Description("The UUID of the security incident")),
	), s.handlePublishSecurityIncident)

	s.mcp.AddTool(mcp.NewTool("resolve_security_incident",
		mcp.WithDescription("Resolve an active security incident. Requires confirm=true."),
		mcp.WithBoolean("confirm", mcp.Required(), mcp.Description("Must be true to resolve the incident")),
		mcp.WithString("id", mcp.Required(), mcp.Description("The UUID of the security incident")),
	), s.handleResolveSecurityIncident)

	s.mcp.AddTool(mcp.NewTool("archive_security_incident",
		mcp.WithDescription("Archive a security incident. Requires confirm=true."),
		mcp.WithBoolean("confirm", mcp.Required(), mcp.Description("Must be true to archive the incident")),
		mcp.WithString("id", mcp.Required(), mcp.Description("The UUID of the security incident")),
	), s.handleArchiveSecurityIncident)

	s.mcp.AddTool(mcp.NewTool("create_security_incident_update",
		mcp.WithDescription("Add a timeline update to a security incident. Requires operator organization permissions and confirm=true."),
		mcp.WithBoolean("confirm", mcp.Required(), mcp.Description("Must be true to create the timeline update")),
		mcp.WithString("security_incident_id", mcp.Required(), mcp.Description("The UUID of the security incident")),
		mcp.WithString("title", mcp.Required(), mcp.Description("Update title")),
		mcp.WithString("update_type", mcp.Required(), mcp.Description("Update type: indicator_added, indicator_withdrawn, guidance_changed, status_changed, source_added, correction")),
		mcp.WithString("occurred_at", mcp.Required(), mcp.Description("When the update occurred, as ISO8601 datetime")),
		mcp.WithString("body", mcp.Description("Update body")),
		mcp.WithBoolean("customer_visible", mcp.Description("Whether this update is visible to customers")),
	), s.handleCreateSecurityIncidentUpdate)

	s.mcp.AddTool(mcp.NewTool("get_security_incident_creation_approval",
		mcp.WithDescription("Operator only. Inspect creation approval and pending revisions. Null means no approval. A revoked approval is historical."),
		mcp.WithString("incident_id", mcp.Required(), mcp.Description("Incident UUID")),
	), s.handleGetSecurityIncidentCreationApproval)

	s.mcp.AddTool(mcp.NewTool("approve_security_incident_creation",
		mcp.WithDescription("Operator only. Approve vulnerability creation for eligible environments. May trigger backfill. Separate from method approval and publication attestation. Freeze rules, markers and methods from scan through approval or rerun and review again. Requires the latest completed scan, unexpired (default 24 hours from creation). Newer pending or failed scans alone do not invalidate it."),
		mcp.WithString("incident_id", mcp.Required(), mcp.Description("Incident UUID")),
		mcp.WithString("dry_run_scan_id", mcp.Required(), mcp.Description("Exact scanId explicitly reviewed from a completed get_security_incident_dry_run_result. Never select automatically.")),
		mcp.WithBoolean("confirm", mcp.Required(), mcp.Description("Explicitly confirm this operation")),
	), s.handleApproveSecurityIncidentCreation)

	s.mcp.AddTool(mcp.NewTool("revoke_security_incident_creation",
		mcp.WithDescription("Operator only. Revoke creation approval while retaining approval history."),
		mcp.WithString("incident_id", mcp.Required(), mcp.Description("Incident UUID")),
		mcp.WithBoolean("confirm", mcp.Required(), mcp.Description("Explicitly confirm this operation")),
	), s.handleRevokeSecurityIncidentCreation)

	s.mcp.AddTool(mcp.NewTool("get_security_incident_review_items",
		mcp.WithDescription("Operator only. Inspect review events and raw evidence. For alias_redirect_blocked_by_ticket_context, the customer unlinks the duplicate ticket, then the operator runs rerun_security_incident_impact_scan. This read changes no tickets or merges."),
		mcp.WithString("incident_id", mcp.Required(), mcp.Description("Incident UUID")),
	), s.handleGetSecurityIncidentReviewItems)

	s.mcp.AddTool(mcp.NewTool("close_security_incident_investigation",
		mcp.WithDescription("Close the current organization's compromise investigation independently of inventory exposure. Closure cannot be undone. Requires Manage Security Incidents and confirm=true."),
		mcp.WithString("incident_id", mcp.Required(), mcp.Description("Incident UUID")),
		mcp.WithString("disposition", mcp.Required(), mcp.Description("no_compromise_found, remediated or accepted_risk")),
		mcp.WithString("evidence", mcp.Required(), mcp.Description("Evidence supporting closure")),
		mcp.WithBoolean("confirm", mcp.Required(), mcp.Description("Explicit confirmation of irreversible closure")),
	), s.handleCloseSecurityIncidentInvestigation)

	s.mcp.AddTool(mcp.NewTool("get_security_incident_findings",
		mcp.WithDescription("Get customer-facing findings for a security incident in the current organization"),
		mcp.WithString("id", mcp.Required(), mcp.Description("The UUID of the security incident")),
		mcp.WithArray("statuses", mcp.Description("Filter finding statuses: active, resolved, suppressed"), mcp.WithStringItems()),
	), s.handleGetSecurityIncidentFindings)

	s.mcp.AddTool(mcp.NewTool("suppress_security_incident_finding",
		mcp.WithDescription("Suppress a specific security incident finding for the current organization. Requires confirm=true and a reason."),
		mcp.WithBoolean("confirm", mcp.Required(), mcp.Description("Must be true to suppress the finding")),
		mcp.WithString("finding_id", mcp.Required(), mcp.Description("The UUID of the finding")),
		mcp.WithString("reason", mcp.Required(), mcp.Description("Suppression reason")),
	), s.handleSuppressSecurityIncidentFinding)

	s.mcp.AddTool(mcp.NewTool("rerun_security_incident_impact_scan",
		mcp.WithDescription("Queue impact scanning for an active or resolved security incident. Requires confirm=true."),
		mcp.WithBoolean("confirm", mcp.Required(), mcp.Description("Must be true to queue the scan")),
		mcp.WithString("id", mcp.Required(), mcp.Description("The UUID of the security incident")),
	), s.handleRerunSecurityIncidentImpactScan)

	s.mcp.AddTool(mcp.NewTool("dry_run_security_incident_impact_scan",
		mcp.WithDescription("Queue a dry-run impact scan for a security incident with active matchable markers. Requires confirm=true."),
		mcp.WithBoolean("confirm", mcp.Required(), mcp.Description("Must be true to queue the dry-run scan")),
		mcp.WithString("id", mcp.Required(), mcp.Description("The UUID of the security incident")),
	), s.handleDryRunSecurityIncidentImpactScan)

	s.mcp.AddTool(mcp.NewTool("get_security_incident_dry_run_result",
		mcp.WithDescription("Get the latest scan and its own scanId (null without a scan). Only review completed results for creation approval. Pending and failed IDs cannot be approved. Operator-only. Poll no more than once every 2 seconds after queueing a dry run. Without org_id returns org summaries; with org_id returns paginated findings."),
		mcp.WithString("incident_id", mcp.Required(), mcp.Description("The UUID of the security incident")),
		mcp.WithString("org_id", mcp.Description("Organization UUID to fetch detailed dry-run findings for")),
		mcp.WithNumber("limit", mcp.Description("Maximum number of findings to return when org_id is provided (default: 50, max: 100)")),
		mcp.WithString("after", mcp.Description("Cursor for the next findings page")),
	), s.handleGetSecurityIncidentDryRunResult)

	// Policy tools
	s.mcp.AddTool(mcp.NewTool("list_policies",
		mcp.WithDescription("List security policies in the organization"),
		mcp.WithString("search", mcp.Description("Search term to filter policies")),
		mcp.WithNumber("limit", mcp.Description("Maximum number of results to return (default: 20, max: 100)")),
		mcp.WithString("after", mcp.Description("Cursor for the next page. Pass endCursor from the previous call and keep filters the same.")),
	), s.handleListPolicies)

	s.mcp.AddTool(mcp.NewTool("get_policy",
		mcp.WithDescription("Get details of a specific policy including its rules"),
		mcp.WithString("id", mcp.Required(), mcp.Description("The UUID of the policy")),
	), s.handleGetPolicy)

	s.mcp.AddTool(mcp.NewTool("list_policy_violations",
		mcp.WithDescription("List policy evaluation results/violations"),
		mcp.WithString("policy_id", mcp.Description("Filter by policy UUID")),
		mcp.WithString("version_id", mcp.Description("Filter by version UUID")),
		mcp.WithString("result_type", mcp.Description("Filter by result type (pass, fail, warn)")),
		mcp.WithNumber("limit", mcp.Description("Maximum number of results to return (default: 50, max: 100)")),
		mcp.WithString("after", mcp.Description("Cursor for the next page. Pass endCursor from the previous call and keep filters the same.")),
	), s.handleListPolicyViolations)

	s.mcp.AddTool(mcp.NewTool("get_ticketing_status",
		mcp.WithDescription("Get ticketing provider connection/config status and policy application for products/repositories"),
		mcp.WithString("product_id", mcp.Description("Optional product UUID to inspect one product/repository")),
		mcp.WithNumber("products_limit", mcp.Description("Maximum number of products to inspect when product_id is omitted (default: 20)")),
		mcp.WithString("products_after", mcp.Description("Cursor for the next products page")),
		mcp.WithNumber("policies_limit", mcp.Description("Maximum number of policies to inspect (default: 50)")),
		mcp.WithString("policies_after", mcp.Description("Cursor for the next policies page")),
		mcp.WithNumber("ticket_links_limit", mcp.Description("Maximum number of component vulnerabilities to scan for created ticket links (default: 500)")),
		mcp.WithString("ticket_links_after", mcp.Description("Cursor for the next created-ticket scan page")),
		mcp.WithBoolean("include_created_tickets", mcp.Description("Whether to scan component vulnerabilities for created ticket links (default: true)")),
	), s.handleGetTicketingStatus)

	// License tools
	s.mcp.AddTool(mcp.NewTool("list_licenses",
		mcp.WithDescription("List licenses used in the organization's versions"),
		mcp.WithString("status", mcp.Description("Filter by license status (approved, rejected, unspecified)")),
		mcp.WithString("search", mcp.Description("Search term to filter licenses")),
		mcp.WithNumber("limit", mcp.Description("Maximum number of results to return (default: 50, max: 100)")),
		mcp.WithString("after", mcp.Description("Cursor for the next page. Pass endCursor from the previous call and keep filters the same.")),
	), s.handleListLicenses)
}

// registerResources registers MCP resources
func (s *Server) registerResources() {
	// Register resource templates
	s.mcp.AddResourceTemplate(
		mcp.NewResourceTemplate(
			"version:///{version_id}",
			"Complete version information",
			mcp.WithTemplateMIMEType("application/json"),
		),
		s.handleVersionResource,
	)

	s.mcp.AddResourceTemplate(
		mcp.NewResourceTemplate(
			"version:///{version_id}/components",
			"All components in a version",
			mcp.WithTemplateMIMEType("application/json"),
		),
		s.handleVersionComponentsResource,
	)

	s.mcp.AddResourceTemplate(
		mcp.NewResourceTemplate(
			"version:///{version_id}/vulnerabilities",
			"All vulnerabilities in a version",
			mcp.WithTemplateMIMEType("application/json"),
		),
		s.handleVersionVulnerabilitiesResource,
	)

	s.mcp.AddResourceTemplate(
		mcp.NewResourceTemplate(
			"version:///{version_id}/doctor-results",
			"SBOM Doctor findings for a version",
			mcp.WithTemplateMIMEType("application/json"),
		),
		s.handleVersionDoctorResultsResource,
	)

	s.mcp.AddResourceTemplate(
		mcp.NewResourceTemplate(
			"environment:///{environment_id}/latest-version",
			"Most recent version for an environment",
			mcp.WithTemplateMIMEType("application/json"),
		),
		s.handleEnvironmentLatestVersionResource,
	)

	s.mcp.AddResourceTemplate(
		mcp.NewResourceTemplate(
			"organization:///summary",
			"Organization overview and summary",
			mcp.WithTemplateMIMEType("application/json"),
		),
		s.handleOrganizationSummaryResource,
	)

	s.mcp.AddResourceTemplate(
		mcp.NewResourceTemplate(
			"vulnerability:///{cve_id}",
			"Vulnerability details by CVE ID",
			mcp.WithTemplateMIMEType("application/json"),
		),
		s.handleVulnerabilityResource,
	)
}
