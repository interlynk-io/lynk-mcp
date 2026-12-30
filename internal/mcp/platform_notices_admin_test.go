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
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/interlynk-io/lynk-mcp/internal/api"
	mcpg "github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
	"go.uber.org/zap"
)

var platformNoticeToolNames = []string{
	"list_platform_notices",
	"get_platform_notice",
	"create_platform_notice",
	"update_platform_notice",
	"publish_platform_notice",
	"withdraw_platform_notice",
	"delete_platform_notice",
}

type fakeNoticeAdminClient struct {
	lynkClient
	canManage    bool
	canManageErr error
	createKind   string
	fields       map[string]interface{}
	actionID     string
	result       *api.PlatformNoticeMutationResult
}

func (f *fakeNoticeAdminClient) CanManagePlatformNotices(ctx context.Context) (bool, error) {
	return f.canManage, f.canManageErr
}

func (f *fakeNoticeAdminClient) CreatePlatformNotice(ctx context.Context, kind string, fields map[string]interface{}) (*api.PlatformNoticeMutationResult, error) {
	f.createKind, f.fields = kind, fields
	return f.result, nil
}

func (f *fakeNoticeAdminClient) UpdatePlatformNotice(ctx context.Context, id string, fields map[string]interface{}) (*api.PlatformNoticeMutationResult, error) {
	f.actionID, f.fields = id, fields
	return f.result, nil
}

func (f *fakeNoticeAdminClient) PublishPlatformNotice(ctx context.Context, id string) (*api.PlatformNoticeMutationResult, error) {
	f.actionID = id
	return f.result, nil
}

func (f *fakeNoticeAdminClient) DeletePlatformNotice(ctx context.Context, id string) (*api.PlatformNoticeMutationResult, error) {
	f.actionID = id
	return f.result, nil
}

func newNoticeAdminServer(client *fakeNoticeAdminClient) *Server {
	return &Server{client: client, logger: zap.NewNop(), mcp: server.NewMCPServer("test", "0", server.WithToolCapabilities(true))}
}

func callTool(args map[string]interface{}) mcpg.CallToolRequest {
	var request mcpg.CallToolRequest
	request.Params.Arguments = args
	return request
}

func resultText(t *testing.T, result *mcpg.CallToolResult) string {
	t.Helper()
	text, ok := result.Content[0].(mcpg.TextContent)
	if !ok {
		t.Fatalf("content is %T, want TextContent", result.Content[0])
	}
	return text.Text
}

func TestRegisterOperatorTools_AddsToolsOnlyForOperators(t *testing.T) {
	tests := []struct {
		name   string
		client *fakeNoticeAdminClient
		want   bool
	}{
		{"operator", &fakeNoticeAdminClient{canManage: true}, true},
		{"not an operator", &fakeNoticeAdminClient{canManage: false}, false},
		{"check fails", &fakeNoticeAdminClient{canManageErr: errors.New("timeout")}, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := newNoticeAdminServer(tt.client)
			s.RegisterOperatorTools(context.Background())
			for _, name := range platformNoticeToolNames {
				if got := s.mcp.GetTool(name) != nil; got != tt.want {
					t.Fatalf("%s registered = %v, want %v", name, got, tt.want)
				}
			}
		})
	}
}

func TestPublishAndWithdrawDescriptions_TellClaudeToConfirmFirst(t *testing.T) {
	s := newNoticeAdminServer(&fakeNoticeAdminClient{canManage: true})
	s.RegisterOperatorTools(context.Background())

	for _, name := range []string{"publish_platform_notice", "withdraw_platform_notice", "update_platform_notice"} {
		description := s.mcp.GetTool(name).Tool.Description
		if !strings.Contains(description, "every Interlynk customer") || !strings.Contains(description, "approval") {
			t.Fatalf("%s description doesn't ask for approval before reaching customers: %s", name, description)
		}
	}
}

func TestHandleCreatePlatformNotice_SendsKindAndOnlyGivenFields(t *testing.T) {
	client := &fakeNoticeAdminClient{result: &api.PlatformNoticeMutationResult{Notice: &api.ManagedPlatformNotice{ID: "n1", Status: "DRAFT"}}}
	s := newNoticeAdminServer(client)

	result, _ := s.handleCreatePlatformNotice(context.Background(), callTool(map[string]interface{}{
		"confirm":     true,
		"kind":        "maintenance",
		"description": "Database upgrade.",
		"starts_at":   "2027-01-10T02:00:00Z",
		"title":       nil,
	}))

	if result.IsError {
		t.Fatalf("create failed: %s", resultText(t, result))
	}
	want := map[string]interface{}{"description": "Database upgrade.", "startsAt": "2027-01-10T02:00:00Z"}
	if client.createKind != "MAINTENANCE" || !reflect.DeepEqual(client.fields, want) {
		t.Fatalf("sent kind %q fields %v, want MAINTENANCE %v", client.createKind, client.fields, want)
	}
}

func TestPlatformNoticeUpdateFields_KeepsOmittedAndClearsNullOrNamed(t *testing.T) {
	fields, err := platformNoticeUpdateFields(map[string]interface{}{
		"id":          "n1",
		"description": "New text.",
		"link_url":    nil,
		"clear":       []interface{}{"hide_after"},
	})
	if err != nil {
		t.Fatalf("platformNoticeUpdateFields: %v", err)
	}

	want := map[string]interface{}{"description": "New text.", "linkUrl": nil, "hideAfter": nil}
	if !reflect.DeepEqual(fields, want) {
		t.Fatalf("fields = %v, want %v", fields, want)
	}
}

func TestPlatformNoticeUpdateFields_RejectsBadClears(t *testing.T) {
	tests := map[string]map[string]interface{}{
		"nothing to change": {"id": "n1"},
		"unknown field":     {"clear": []interface{}{"kind"}},
		"set and cleared":   {"title": "Hi", "clear": []interface{}{"title"}},
	}

	for name, args := range tests {
		t.Run(name, func(t *testing.T) {
			if _, err := platformNoticeUpdateFields(args); err == nil {
				t.Fatal("want an error")
			}
		})
	}
}

func TestHandlePublishPlatformNotice_RequiresConfirm(t *testing.T) {
	client := &fakeNoticeAdminClient{}
	s := newNoticeAdminServer(client)

	result, _ := s.handlePublishPlatformNotice(context.Background(), callTool(map[string]interface{}{"id": "n1"}))

	if !result.IsError || client.actionID != "" {
		t.Fatalf("publish without confirm: error=%v sent=%q", result.IsError, client.actionID)
	}
}

func TestHandlePublishPlatformNotice_ShowsFieldErrorsAsTheyAre(t *testing.T) {
	client := &fakeNoticeAdminClient{result: &api.PlatformNoticeMutationResult{
		Errors:      []string{"Ends at must be in the future"},
		FieldErrors: []api.PlatformNoticeFieldError{{Field: "endsAt", Message: "must be in the future"}},
	}}
	s := newNoticeAdminServer(client)

	result, _ := s.handlePublishPlatformNotice(context.Background(), callTool(map[string]interface{}{"id": "n1", "confirm": true}))

	text := resultText(t, result)
	if !result.IsError || !strings.Contains(text, `"field": "endsAt"`) || !strings.Contains(text, `"message": "must be in the future"`) || !strings.Contains(text, "Ends at must be in the future") {
		t.Fatalf("result = %s, want a tool error carrying the API's errors", text)
	}
}

func TestHandleDeletePlatformNotice_ReturnsDeletedID(t *testing.T) {
	client := &fakeNoticeAdminClient{result: &api.PlatformNoticeMutationResult{DeletedID: "n1"}}
	s := newNoticeAdminServer(client)

	result, _ := s.handleDeletePlatformNotice(context.Background(), callTool(map[string]interface{}{"id": "n1", "confirm": true}))

	if result.IsError || !strings.Contains(resultText(t, result), `"deletedId": "n1"`) {
		t.Fatalf("result = %s", resultText(t, result))
	}
}
