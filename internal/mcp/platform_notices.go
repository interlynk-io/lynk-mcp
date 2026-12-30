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
	"time"

	"github.com/interlynk-io/lynk-mcp/internal/api"
	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
	"go.uber.org/zap"
)

// platformNoticeTimeout bounds the notices call. It runs alongside the tool, so it only delays a
// tool that finishes sooner.
const platformNoticeTimeout = 5 * time.Second

const (
	platformNoticeHeader = "┌ Interlynk platform notice (tell the user) " + "────────────────────────"
	platformNoticeFooter = "└" + "────────────────────────────────────────────────────────────────────"
)

// platformNoticeMiddleware puts the visible platform notices before the result of the first tool
// call in the session. A stdio server serves one session, so the first call of the process is the
// first of the session. If the notices call fails, the tool result is returned unchanged.
func (s *Server) platformNoticeMiddleware(next server.ToolHandlerFunc) server.ToolHandlerFunc {
	return func(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		if !s.platformNoticesChecked.CompareAndSwap(false, true) {
			return next(ctx, request)
		}

		notices := make(chan string, 1)
		go func() { notices <- s.platformNoticeText(ctx) }()

		result, err := next(ctx, request)
		text := <-notices
		if err != nil || result == nil || text == "" {
			return result, err
		}

		result.Content = append([]mcp.Content{mcp.NewTextContent(text)}, result.Content...)
		return result, nil
	}
}

// platformNoticeText fetches the visible notices and formats them, or returns "" when there are
// none or the call fails.
func (s *Server) platformNoticeText(ctx context.Context) string {
	ctx, cancel := context.WithTimeout(ctx, platformNoticeTimeout)
	defer cancel()

	result, err := s.client.GetPlatformNotices(ctx)
	if err != nil {
		s.logger.Warn("failed to fetch platform notices", zap.Error(err))
		return ""
	}

	return formatPlatformNotices(result)
}

// formatPlatformNotices renders each notice as a marked block, with times in UTC. "Now" is the
// server's time, so a wrong local clock can't make a window look upcoming or in progress.
func formatPlatformNotices(result *api.PlatformNotices) string {
	if result == nil {
		return ""
	}

	blocks := make([]string, 0, len(result.Notices))
	for _, notice := range result.Notices {
		lines := platformNoticeLines(notice, result.ServerTime)
		if len(lines) == 0 {
			continue
		}

		var b strings.Builder
		b.WriteString(platformNoticeHeader + "\n")
		for _, line := range lines {
			for _, part := range strings.Split(line, "\n") {
				b.WriteString(strings.TrimRight("│ "+part, " ") + "\n")
			}
		}
		b.WriteString(platformNoticeFooter)
		blocks = append(blocks, b.String())
	}

	return strings.Join(blocks, "\n")
}

func platformNoticeLines(notice api.PlatformNotice, now time.Time) []string {
	description := strings.TrimSpace(notice.Description)
	var lines []string

	switch notice.Kind {
	case api.PlatformNoticeKindMaintenance:
		switch {
		case notice.Status == api.PlatformNoticeStatusCancelled:
			if notice.StartsAt == nil {
				return []string{"Scheduled maintenance is cancelled."}
			}
			return []string{fmt.Sprintf("Maintenance on %s is cancelled.", formatNoticeDate(*notice.StartsAt))}
		case notice.StartsAt != nil && !now.Before(*notice.StartsAt):
			if notice.EndsAt != nil {
				lines = append(lines, fmt.Sprintf("Maintenance in progress until %s.", formatNoticeTime(*notice.EndsAt)))
			} else {
				lines = append(lines, "Maintenance in progress.")
			}
		case notice.RescheduledAt != nil:
			lines = append(lines, fmt.Sprintf("Maintenance moved to %s.", formatNoticeWindow(notice.StartsAt, notice.EndsAt)))
		default:
			lines = append(lines, fmt.Sprintf("Scheduled maintenance: %s.", formatNoticeWindow(notice.StartsAt, notice.EndsAt)))
		}
	case api.PlatformNoticeKindAnnouncement:
		if title := strings.TrimSpace(notice.Title); title != "" {
			lines = append(lines, strings.TrimSuffix(title, ".")+".")
		}
	}

	if description != "" {
		lines = append(lines, description)
	}
	if notice.Kind == api.PlatformNoticeKindAnnouncement && notice.LinkURL != "" {
		lines = append(lines, "Read more: "+notice.LinkURL)
	}

	return lines
}

const (
	noticeDateLayout = "Mon 2 Jan 2006"
	noticeTimeLayout = "15:04"
)

func formatNoticeDate(t time.Time) string {
	return t.UTC().Format(noticeDateLayout)
}

func formatNoticeTime(t time.Time) string {
	t = t.UTC()
	return t.Format(noticeDateLayout) + ", " + t.Format(noticeTimeLayout) + " UTC"
}

// formatNoticeWindow writes a window on one day as "Tue 30 Dec 2026, 14:00–16:00 UTC" and one that
// crosses midnight UTC with both dates.
func formatNoticeWindow(startsAt, endsAt *time.Time) string {
	switch {
	case startsAt == nil && endsAt == nil:
		return "time to be announced"
	case endsAt == nil:
		return "from " + formatNoticeTime(*startsAt)
	case startsAt == nil:
		return "until " + formatNoticeTime(*endsAt)
	}

	start, end := startsAt.UTC(), endsAt.UTC()
	if start.Format(noticeDateLayout) == end.Format(noticeDateLayout) {
		return start.Format(noticeDateLayout) + ", " + start.Format(noticeTimeLayout) + "–" + end.Format(noticeTimeLayout) + " UTC"
	}

	return formatNoticeTime(start) + " – " + formatNoticeTime(end)
}
