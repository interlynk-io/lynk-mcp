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
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/interlynk-io/lynk-mcp/internal/api"
	mcpg "github.com/mark3labs/mcp-go/mcp"
	"go.uber.org/zap"
)

type fakeNoticeClient struct {
	lynkClient
	notices *api.PlatformNotices
	err     error
	calls   atomic.Int32
}

func (f *fakeNoticeClient) GetPlatformNotices(ctx context.Context) (*api.PlatformNotices, error) {
	f.calls.Add(1)
	return f.notices, f.err
}

func noticeTime(value string) *time.Time {
	t, err := time.Parse(time.RFC3339, value)
	if err != nil {
		panic(err)
	}
	return &t
}

func scheduledMaintenance() *api.PlatformNotices {
	return &api.PlatformNotices{
		ServerTime: *noticeTime("2026-12-30T10:00:00Z"),
		Notices: []api.PlatformNotice{{
			ID:          "notice-1",
			Kind:        api.PlatformNoticeKindMaintenance,
			Status:      api.PlatformNoticeStatusPublished,
			Description: "Database upgrade. The Interlynk API will be unavailable.",
			StartsAt:    noticeTime("2026-12-30T14:00:00Z"),
			EndsAt:      noticeTime("2026-12-30T16:00:00Z"),
		}},
	}
}

func toolText(t *testing.T, result *mcpg.CallToolResult) []string {
	t.Helper()
	texts := make([]string, len(result.Content))
	for i, content := range result.Content {
		text, ok := content.(mcpg.TextContent)
		if !ok {
			t.Fatalf("content %d is %T, want TextContent", i, content)
		}
		texts[i] = text.Text
	}
	return texts
}

func echoHandler(ctx context.Context, request mcpg.CallToolRequest) (*mcpg.CallToolResult, error) {
	return mcpg.NewToolResultText(`{"products":[]}`), nil
}

func TestPlatformNoticeMiddleware_PutsNoticesBeforeTheFirstResultOnly(t *testing.T) {
	client := &fakeNoticeClient{notices: scheduledMaintenance()}
	server := &Server{client: client, logger: zap.NewNop()}
	handler := server.platformNoticeMiddleware(echoHandler)

	first, err := handler(context.Background(), mcpg.CallToolRequest{})
	if err != nil {
		t.Fatalf("first call: %v", err)
	}
	texts := toolText(t, first)
	if len(texts) != 2 || !strings.Contains(texts[0], "Interlynk platform notice (tell the user)") || texts[1] != `{"products":[]}` {
		t.Fatalf("first result = %q, want the notice then the tool result", texts)
	}

	second, _ := handler(context.Background(), mcpg.CallToolRequest{})
	if texts := toolText(t, second); len(texts) != 1 {
		t.Fatalf("second result = %q, want the tool result only", texts)
	}
	if got := client.calls.Load(); got != 1 {
		t.Fatalf("notices fetched %d times, want 1", got)
	}
}

func TestPlatformNoticeMiddleware_LeavesResultUnchangedWhenNoticesFail(t *testing.T) {
	server := &Server{client: &fakeNoticeClient{err: errors.New("boom")}, logger: zap.NewNop()}

	result, err := server.platformNoticeMiddleware(echoHandler)(context.Background(), mcpg.CallToolRequest{})
	if err != nil {
		t.Fatalf("call: %v", err)
	}
	if texts := toolText(t, result); len(texts) != 1 || texts[0] != `{"products":[]}` {
		t.Fatalf("result = %q, want the tool result unchanged", texts)
	}
}

func TestPlatformNoticeMiddleware_AddsNothingWhenNoNoticesAreVisible(t *testing.T) {
	server := &Server{client: &fakeNoticeClient{notices: &api.PlatformNotices{}}, logger: zap.NewNop()}

	result, _ := server.platformNoticeMiddleware(echoHandler)(context.Background(), mcpg.CallToolRequest{})
	if texts := toolText(t, result); len(texts) != 1 {
		t.Fatalf("result = %q, want the tool result only", texts)
	}
}

func TestFormatPlatformNotices_ScheduledMaintenanceMatchesMockup(t *testing.T) {
	want := platformNoticeHeader + "\n" +
		"│ Scheduled maintenance: Wed 30 Dec 2026, 14:00–16:00 UTC.\n" +
		"│ Database upgrade. The Interlynk API will be unavailable.\n" +
		platformNoticeFooter
	if got := formatPlatformNotices(scheduledMaintenance()); got != want {
		t.Fatalf("got\n%s\nwant\n%s", got, want)
	}
}

func TestFormatPlatformNotices_HeadlineFollowsServerTimeAndStatus(t *testing.T) {
	tests := []struct {
		name string
		edit func(*api.PlatformNotices)
		want string
	}{
		{
			name: "in progress",
			edit: func(n *api.PlatformNotices) { n.ServerTime = *noticeTime("2026-12-30T15:00:00Z") },
			want: "Maintenance in progress until Wed 30 Dec 2026, 16:00 UTC.",
		},
		{
			name: "rescheduled",
			edit: func(n *api.PlatformNotices) { n.Notices[0].RescheduledAt = noticeTime("2026-12-29T09:00:00Z") },
			want: "Maintenance moved to Wed 30 Dec 2026, 14:00–16:00 UTC.",
		},
		{
			name: "crosses midnight",
			edit: func(n *api.PlatformNotices) { n.Notices[0].EndsAt = noticeTime("2026-12-31T02:00:00Z") },
			want: "Scheduled maintenance: Wed 30 Dec 2026, 14:00 UTC – Thu 31 Dec 2026, 02:00 UTC.",
		},
		{
			name: "cancelled",
			edit: func(n *api.PlatformNotices) { n.Notices[0].Status = api.PlatformNoticeStatusCancelled },
			want: "│ Maintenance on Wed 30 Dec 2026 is cancelled.\n└",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			notices := scheduledMaintenance()
			tt.edit(notices)
			if got := formatPlatformNotices(notices); !strings.Contains(got, tt.want) {
				t.Fatalf("got\n%s\nwant it to contain %q", got, tt.want)
			}
		})
	}
}

func TestFormatPlatformNotices_AnnouncementShowsTitleDescriptionAndLink(t *testing.T) {
	notices := &api.PlatformNotices{Notices: []api.PlatformNotice{{
		Kind:        api.PlatformNoticeKindAnnouncement,
		Status:      api.PlatformNoticeStatusPublished,
		Title:       "SPDX 3 export",
		Description: "Download SBOMs as SPDX 3.0.",
		LinkURL:     "https://interlynk.io/spdx3",
	}}}

	want := "│ SPDX 3 export.\n│ Download SBOMs as SPDX 3.0.\n│ Read more: https://interlynk.io/spdx3\n"
	if got := formatPlatformNotices(notices); !strings.Contains(got, want) {
		t.Fatalf("got\n%s\nwant it to contain %q", got, want)
	}
}

// The middleware is registered on the real server, and the notices call goes out as its own
// public operation alongside the tool's own request.
func TestNewServer_FirstToolCallCarriesPlatformNotices(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if strings.Contains(string(body), "platformNotices") {
			if strings.Contains(string(body), "organization") {
				t.Errorf("platformNotices was combined with another field: %s", body)
			}
			_, _ = io.WriteString(w, `{"data":{"platformNotices":{"serverTime":"2026-12-30T10:00:00Z","notices":[{"__typename":"MaintenanceNotice","id":"n1","kind":"MAINTENANCE","status":"PUBLISHED","revision":1,"description":"Database upgrade.","startsAt":"2026-12-30T14:00:00Z","endsAt":"2026-12-30T16:00:00Z"}]}}}`)
			return
		}
		_, _ = io.WriteString(w, `{"data":{"organization":{"id":"org-1","name":"Acme","updatedAt":"2026-12-01T00:00:00Z"},"organizationMetric":{}}}`)
	}))
	defer backend.Close()

	server := newServerForEndpoint(t, backend.URL)
	response := server.mcp.HandleMessage(context.Background(), json.RawMessage(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_organization","arguments":{}}}`))

	encoded, _ := json.Marshal(response)
	if !strings.Contains(string(encoded), "Scheduled maintenance: Wed 30 Dec 2026, 14:00–16:00 UTC.") {
		t.Fatalf("response has no platform notice: %s", encoded)
	}
	if !strings.Contains(string(encoded), "Acme") {
		t.Fatalf("response lost the tool result: %s", encoded)
	}
}

func newServerForEndpoint(t *testing.T, endpoint string) *Server {
	t.Helper()
	return NewServer(api.NewClient(endpoint, "lynk_test_token", 5*time.Second), zap.NewNop())
}
