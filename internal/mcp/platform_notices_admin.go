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
	"fmt"
	"strings"

	"github.com/interlynk-io/lynk-mcp/internal/api"
	"github.com/mark3labs/mcp-go/mcp"
	"go.uber.org/zap"
)

const (
	defaultPlatformNoticeLimit = 25
	maxPlatformNoticeLimit     = 100
)

// platformNoticeInputs maps the tools' argument names to the API's input names.
var platformNoticeInputs = []struct{ arg, field string }{
	{"description", "description"},
	{"visible_from", "visibleFrom"},
	{"starts_at", "startsAt"},
	{"ends_at", "endsAt"},
	{"title", "title"},
	{"link_url", "linkUrl"},
	{"hide_after", "hideAfter"},
}

// RegisterOperatorTools adds the platform notice tools when the caller is an admin of the
// Interlynk operator organization. Everyone else never sees them; the API refuses them anyway.
// Call it before Serve, so the tools are in the first tools/list.
func (s *Server) RegisterOperatorTools(ctx context.Context) {
	canManage, err := s.client.CanManagePlatformNotices(ctx)
	if err != nil {
		s.logger.Warn("could not check platform notice permissions; operator tools are off", zap.Error(err))
		return
	}
	if !canManage {
		return
	}

	s.registerPlatformNoticeTools()
	s.logger.Info("platform notice operator tools enabled")
}

func platformNoticeFieldOptions() []mcp.ToolOption {
	return []mcp.ToolOption{
		mcp.WithString("description", mcp.Description("Notice text shown to users")),
		mcp.WithString("visible_from", mcp.Description("When users start seeing the notice, ISO 8601 (e.g. 2027-01-06T02:00:00Z). Must come before starts_at or hide_after")),
		mcp.WithString("starts_at", mcp.Description("Maintenance only: window start, ISO 8601")),
		mcp.WithString("ends_at", mcp.Description("Maintenance only: window end, ISO 8601. Must be after starts_at and in the future")),
		mcp.WithString("title", mcp.Description("Announcement only: headline")),
		mcp.WithString("link_url", mcp.Description("Announcement only: \"Read more\" link; must start with https://")),
		mcp.WithString("hide_after", mcp.Description("Announcement only: when users stop seeing it, ISO 8601. Must be in the future")),
	}
}

func (s *Server) registerPlatformNoticeTools() {
	s.mcp.AddTool(mcp.NewTool("list_platform_notices",
		mcp.WithDescription("Operator only. List every Interlynk platform notice (maintenance windows and announcements) in any status, newest first. Returns hasMore and endCursor for paging."),
		mcp.WithNumber("limit", mcp.Description(fmt.Sprintf("Maximum number of notices to return (default: %d, max: %d)", defaultPlatformNoticeLimit, maxPlatformNoticeLimit))),
		mcp.WithString("after", mcp.Description("Cursor for the next page: endCursor from the previous call")),
	), s.handleListPlatformNotices)

	s.mcp.AddTool(mcp.NewTool("get_platform_notice",
		mcp.WithDescription("Operator only. Get one platform notice with its creator and its audit trail (events, oldest first, each with action, actor, revision and fieldChanges as {field: [before, after]})."),
		mcp.WithString("id", mcp.Required(), mcp.Description("The UUID of the notice")),
	), s.handleGetPlatformNotice)

	createOptions := append([]mcp.ToolOption{
		mcp.WithDescription("Operator only. Save a platform notice as a draft; customers don't see it until it is published. A MAINTENANCE notice uses description, visible_from, starts_at and ends_at; an ANNOUNCEMENT uses title, description, link_url, visible_from and hide_after. Fields that don't belong to the kind come back as field errors. A draft may leave any field out. Requires confirm=true."),
		mcp.WithBoolean("confirm", mcp.Required(), mcp.Description("Must be true to create the draft")),
		mcp.WithString("kind", mcp.Required(), mcp.Description("MAINTENANCE or ANNOUNCEMENT")),
	}, platformNoticeFieldOptions()...)
	s.mcp.AddTool(mcp.NewTool("create_platform_notice", createOptions...), s.handleCreatePlatformNotice)

	updateOptions := append([]mcp.ToolOption{
		mcp.WithDescription("Operator only. Edit a draft or published platform notice. Pass only the fields that change: a field left out stays as it is. To clear a field, name it in clear (or pass it as null). Editing a published notice changes what every Interlynk customer sees, so show the user the change and get their approval before calling. Cancelled and taken-down notices can't be edited. Requires confirm=true."),
		mcp.WithBoolean("confirm", mcp.Required(), mcp.Description("Must be true to update the notice")),
		mcp.WithString("id", mcp.Required(), mcp.Description("The UUID of the notice")),
		mcp.WithArray("clear", mcp.Description("Fields to clear, by argument name (e.g. link_url, hide_after)"), mcp.WithStringItems()),
	}, platformNoticeFieldOptions()...)
	s.mcp.AddTool(mcp.NewTool("update_platform_notice", updateOptions...), s.handleUpdatePlatformNotice)

	s.mcp.AddTool(mcp.NewTool("publish_platform_notice",
		mcp.WithDescription("Operator only. Publish a draft platform notice. It reaches every Interlynk customer, in the dashboard and in lynk-mcp, from its visible_from time. Before calling, show the user the notice (get_platform_notice) and get their explicit approval to publish it. Publishing runs the full checks and returns a field error for each field that fails. Requires confirm=true."),
		mcp.WithBoolean("confirm", mcp.Required(), mcp.Description("Must be true to publish the notice")),
		mcp.WithString("id", mcp.Required(), mcp.Description("The UUID of the draft notice")),
	), s.handlePublishPlatformNotice)

	s.mcp.AddTool(mcp.NewTool("withdraw_platform_notice",
		mcp.WithDescription("Operator only. Withdraw a published platform notice: a maintenance becomes CANCELLED and customers who saw it are told it is cancelled; an announcement becomes TAKEN_DOWN and disappears for everyone at once. This reaches every Interlynk customer and can't be undone, so get the user's explicit approval before calling. Requires confirm=true."),
		mcp.WithBoolean("confirm", mcp.Required(), mcp.Description("Must be true to withdraw the notice")),
		mcp.WithString("id", mcp.Required(), mcp.Description("The UUID of the published notice")),
	), s.handleWithdrawPlatformNotice)

	s.mcp.AddTool(mcp.NewTool("delete_platform_notice",
		mcp.WithDescription("Operator only. Delete a draft platform notice. A published notice can't be deleted; withdraw it instead. Requires confirm=true."),
		mcp.WithBoolean("confirm", mcp.Required(), mcp.Description("Must be true to delete the draft")),
		mcp.WithString("id", mcp.Required(), mcp.Description("The UUID of the draft notice")),
	), s.handleDeletePlatformNotice)
}

func (s *Server) handleListPlatformNotices(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	args := toolArguments(request)
	limit := getIntParam(args, "limit", defaultPlatformNoticeLimit)
	if limit < 1 || limit > maxPlatformNoticeLimit {
		return newToolResultError(fmt.Sprintf("limit must be between 1 and %d", maxPlatformNoticeLimit)), nil
	}
	after, _ := args["after"].(string)

	result, err := s.client.ListManagedPlatformNotices(ctx, limit, after)
	if err != nil {
		return newToolResultError(fmt.Sprintf("Failed to list platform notices: %v", err)), nil
	}

	notices := result.Notices
	if notices == nil {
		notices = []api.ManagedPlatformNotice{}
	}
	return formatResult(map[string]interface{}{
		"notices":    notices,
		"totalCount": result.TotalCount,
		"hasMore":    result.HasNextPage,
		"endCursor":  result.EndCursor,
	})
}

func (s *Server) handleGetPlatformNotice(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	id, ok := toolArguments(request)["id"].(string)
	if !ok || id == "" {
		return newToolResultError("Missing required parameter: id"), nil
	}

	notice, err := s.client.GetManagedPlatformNotice(ctx, id)
	if err != nil {
		return newToolResultError(fmt.Sprintf("Failed to get platform notice: %v", err)), nil
	}
	if notice == nil {
		return newToolResultError("Platform notice not found"), nil
	}

	return formatResult(notice)
}

func (s *Server) handleCreatePlatformNotice(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	args := toolArguments(request)
	if !confirmed(args) {
		return newToolResultError("Missing required confirmation: confirm must be true for create_platform_notice"), nil
	}

	kind, _ := args["kind"].(string)
	kind = strings.ToUpper(strings.TrimSpace(kind))
	if kind != "MAINTENANCE" && kind != "ANNOUNCEMENT" {
		return newToolResultError("Missing or invalid parameter: kind must be MAINTENANCE or ANNOUNCEMENT"), nil
	}

	fields := map[string]interface{}{}
	for _, input := range platformNoticeInputs {
		value, present := args[input.arg]
		if !present || value == nil {
			continue
		}
		text, ok := value.(string)
		if !ok {
			return newToolResultError(fmt.Sprintf("Invalid parameter: %s must be a string", input.arg)), nil
		}
		fields[input.field] = text
	}

	result, err := s.client.CreatePlatformNotice(ctx, kind, fields)
	return platformNoticeMutationResult("create platform notice", result, err)
}

func (s *Server) handleUpdatePlatformNotice(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	args := toolArguments(request)
	if !confirmed(args) {
		return newToolResultError("Missing required confirmation: confirm must be true for update_platform_notice"), nil
	}
	id, ok := args["id"].(string)
	if !ok || id == "" {
		return newToolResultError("Missing required parameter: id"), nil
	}

	fields, err := platformNoticeUpdateFields(args)
	if err != nil {
		return newToolResultError(err.Error()), nil
	}

	result, err := s.client.UpdatePlatformNotice(ctx, id, fields)
	return platformNoticeMutationResult("update platform notice", result, err)
}

// platformNoticeUpdateFields keeps an argument left out unchanged and clears one sent as null or
// named in clear.
func platformNoticeUpdateFields(args map[string]interface{}) (map[string]interface{}, error) {
	fields := map[string]interface{}{}
	for _, input := range platformNoticeInputs {
		value, present := args[input.arg]
		if !present {
			continue
		}
		switch v := value.(type) {
		case nil:
			fields[input.field] = nil
		case string:
			fields[input.field] = v
		default:
			return nil, fmt.Errorf("Invalid parameter: %s must be a string or null", input.arg)
		}
	}

	if raw, present := args["clear"]; present && raw != nil {
		names, ok := raw.([]interface{})
		if !ok {
			return nil, fmt.Errorf("Invalid parameter: clear must be a list of field names")
		}
		for _, item := range names {
			name, _ := item.(string)
			field := ""
			for _, input := range platformNoticeInputs {
				if input.arg == name {
					field = input.field
				}
			}
			if field == "" {
				return nil, fmt.Errorf("Invalid parameter: clear names unknown field %q", item)
			}
			if value, set := fields[field]; set && value != nil {
				return nil, fmt.Errorf("Invalid parameters: %s is both set and cleared", name)
			}
			fields[field] = nil
		}
	}

	if len(fields) == 0 {
		return nil, fmt.Errorf("Nothing to update: pass at least one field to change or clear")
	}
	return fields, nil
}

func (s *Server) handlePublishPlatformNotice(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	return s.platformNoticeAction(ctx, request, "publish_platform_notice", "publish platform notice", s.client.PublishPlatformNotice)
}

func (s *Server) handleWithdrawPlatformNotice(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	return s.platformNoticeAction(ctx, request, "withdraw_platform_notice", "withdraw platform notice", s.client.WithdrawPlatformNotice)
}

func (s *Server) handleDeletePlatformNotice(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	return s.platformNoticeAction(ctx, request, "delete_platform_notice", "delete platform notice", s.client.DeletePlatformNotice)
}

func (s *Server) platformNoticeAction(
	ctx context.Context,
	request mcp.CallToolRequest,
	tool, action string,
	call func(context.Context, string) (*api.PlatformNoticeMutationResult, error),
) (*mcp.CallToolResult, error) {
	args := toolArguments(request)
	if !confirmed(args) {
		return newToolResultError(fmt.Sprintf("Missing required confirmation: confirm must be true for %s", tool)), nil
	}
	id, ok := args["id"].(string)
	if !ok || id == "" {
		return newToolResultError("Missing required parameter: id"), nil
	}

	result, err := call(ctx, id)
	return platformNoticeMutationResult(action, result, err)
}

// platformNoticeMutationResult returns the API's errors and field errors unchanged, as a tool
// error, so the user sees exactly what the backend refused.
func platformNoticeMutationResult(action string, result *api.PlatformNoticeMutationResult, err error) (*mcp.CallToolResult, error) {
	if err != nil {
		return newToolResultError(fmt.Sprintf("Failed to %s: %v", action, err)), nil
	}

	if len(result.Errors) > 0 || len(result.FieldErrors) > 0 {
		fieldErrors := result.FieldErrors
		if fieldErrors == nil {
			fieldErrors = []api.PlatformNoticeFieldError{}
		}
		formatted, _ := formatResult(map[string]interface{}{
			"message":     fmt.Sprintf("The API refused to %s. Show these errors to the user as they are.", action),
			"errors":      result.Errors,
			"fieldErrors": fieldErrors,
		})
		formatted.IsError = true
		return formatted, nil
	}

	if result.DeletedID != "" {
		return formatResult(map[string]interface{}{"deletedId": result.DeletedID})
	}
	if result.Notice == nil {
		return newToolResultError(fmt.Sprintf("Failed to %s: API returned no notice", action)), nil
	}
	return formatResult(map[string]interface{}{"platformNotice": result.Notice})
}
