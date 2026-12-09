package daemon

import (
	"context"
	"encoding/json/v2"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.kenn.io/roborev/internal/config"
	"go.kenn.io/roborev/internal/kata"
	"go.kenn.io/roborev/internal/storage"
	"go.kenn.io/roborev/internal/testutil"
	"go.kenn.io/roborev/pkg/structuredreview"
)

func TestHumaFindingSummaryOptions(t *testing.T) {
	srv, db, _ := newTestServer(t)
	repo := testutil.CreateTestRepo(t, db)
	testutil.CreateCompletedReview(t, db, repo.ID, "finding-sha", "test", "No issues found.")
	plain := serveHuma(t, srv, http.MethodGet, "/api/summary", nil)
	require.Equal(t, http.StatusOK, plain.Code)
	assert.NotContains(t, plain.Body.String(), `"findings"`)
	for _, query := range []string{"by=agent", "min_samples=5"} {
		rr := serveHuma(t, srv, http.MethodGet, "/api/summary?"+query, nil)
		assert.Equal(t, http.StatusBadRequest, rr.Code, query)
	}
	for _, query := range []string{"findings=true&by=unknown", "findings=true&min_samples=-1", "findings=true&min_samples=0", "findings=true&min_samples=bad"} {
		rr := serveHuma(t, srv, http.MethodGet, "/api/summary?"+query, nil)
		assert.Equal(t, http.StatusUnprocessableEntity, rr.Code, query)
	}
	rr := serveHuma(t, srv, http.MethodGet, "/api/summary?findings=true&by=agent&min_samples=1", nil)
	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	var s storage.Summary
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &s))
	require.NotNil(t, s.Findings)
	assert.Equal(t, "agent", s.Findings.GroupBy)
	assert.Equal(t, 1, s.Findings.MinSamples)
	assert.Equal(t, 1, s.Findings.LogicalReviews)

	memberResp := serveHuma(t, srv, http.MethodGet, "/api/summary?findings=true&by=member", nil)
	require.Equal(t, http.StatusOK, memberResp.Code, memberResp.Body.String())
	var memberSummary storage.Summary
	require.NoError(t, json.Unmarshal(memberResp.Body.Bytes(), &memberSummary))
	require.NotNil(t, memberSummary.Findings)
	assert.Equal(t, "member", memberSummary.Findings.GroupBy)
	assert.Empty(t, memberSummary.Findings.Rows)
	require.NotNil(t, memberSummary.Findings.Members)
	assert.Empty(t, memberSummary.Findings.Members.Rows)
}

func TestFindingSummaryAndInsightsLiveKata(t *testing.T) {
	server, fake := kataAPIServer(t)
	fake.Principal = "reviewer"

	repo := testutil.NewGitRepo(t)
	sha := repo.CommitFile("retry.go", "package retry\n", "init")
	bindToReviews(t, repo, fake)
	server.configWatcher.Config().Hooks = []config.HookConfig{{
		Event: "review.completed", Type: "kata", Findings: config.KataFindingsComments,
	}}
	findings := []structuredreview.Finding{
		{Severity: "high", Location: "retry.go:12", Problem: "Optional operation may need a retry", Fix: "Add retry"},
	}
	job, _ := seedFailedStructuredReview(t, server.db, repo.Path(), sha, findings)
	_, err := server.db.ExecContext(t.Context(), `UPDATE review_jobs SET branch = 'main' WHERE id = ?`, job.ID)
	require.NoError(t, err)

	code, pub := doDaemonJSON[KataDiscussionResponse](t, server, http.MethodPost, "/api/kata/publish", KataPublishRequest{JobID: job.ID})
	require.Equal(t, http.StatusOK, code)
	require.Equal(t, "complete", pub.State)

	evidence := "Accepted tradeoff: adding retries breaks strict caller timeout budget in retry.go."
	code, _ = doDaemonJSON[KataCommentResponse](t, server, http.MethodPost, "/api/kata/comment", KataCommentRequest{
		JobID: job.ID, Target: "1", Kind: "refute", Reason: new(kata.RefuteReasonRiskAccepted), Body: evidence,
	})
	require.Equal(t, http.StatusOK, code)

	// Summary endpoint reads live Kata replies and counts risk-accepted refutes.
	resp := serveHuma(t, server, http.MethodGet, "/api/summary?findings=true&all=true", nil)
	require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
	var summary storage.Summary
	require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &summary))
	require.NotNil(t, summary.Findings)
	assert.Equal(t, "available", summary.Findings.Kata.State)
	assert.Equal(t, 1, summary.Findings.Kata.Labeled)
	assert.Equal(t, 1, summary.Findings.Kata.ExplicitReasons)
	assert.Equal(t, 1, summary.Findings.Total.Refuted)
	assert.Equal(t, 1, summary.Findings.Total.RefuteReasons.RiskAccepted)

	// Insights prompt includes live Kata refute reason counts and attribution.
	promptText, count, err := server.buildInsightsPrompt(t.Context(), repo.Path(), "main", time.Now().Add(-time.Hour))
	require.NoError(t, err)
	assert.Equal(t, 1, count)
	assert.Contains(t, promptText, "**Refute reasons:** false-positive: 0, spurious: 0, risk-accepted: 1, unspecified: 0")
	assert.Contains(t, promptText, `refuted (risk-accepted)`)
	assert.Contains(t, promptText, `Kata refute (risk-accepted) by reviewer/roborev:`)

	// Remote summary callers never probe local Kata.
	remoteReq := httptest.NewRequestWithContext(withRemoteBrowserPrincipal(t.Context()), http.MethodGet, "/api/summary?findings=true&all=true", nil)
	remoteW := httptest.NewRecorder()
	server.Handler().ServeHTTP(remoteW, remoteReq)
	require.Equal(t, http.StatusOK, remoteW.Code, remoteW.Body.String())
	var remoteSummary storage.Summary
	require.NoError(t, json.Unmarshal(remoteW.Body.Bytes(), &remoteSummary))
	require.NotNil(t, remoteSummary.Findings)
	assert.Equal(t, "unavailable", remoteSummary.Findings.Kata.State)
	assert.Zero(t, remoteSummary.Findings.Total.Refuted)
}

func findingSummaryFixture(t *testing.T) (*Server, *storage.DB, storage.FindingKataSource) {
	t.Helper()
	s, db, dir := newTestServer(t)
	repo, err := db.GetOrCreateRepo(dir)
	require.NoError(t, err)
	job := enqueueCompletedInsightsReviewJob(t, db, repo.ID, "base..head", "main", storage.JobTypeReview, failingInsightsOutput("Optional operation may need a retry"))
	stats, err := db.GetFindingStats(t.Context(), storage.SummaryOptions{}, "severity")
	require.NoError(t, err)
	require.NotEmpty(t, stats.KataSources(), "job %d", job.ID)
	return s, db, stats.KataSources()[0]
}

func findingSummaryResult(source storage.FindingKataSource) storage.FindingKataReview {
	return storage.FindingKataReview{
		Source:   source,
		Complete: true,
		ReadAt:   time.Now(),
		Findings: []storage.FindingKataFinding{{
			Index:        0,
			RootUID:      "root-a",
			VersionValid: true,
			Replies: []storage.FindingKataReply{{
				UID:           "reply-a",
				TargetUID:     "root-a",
				Author:        "reviewer",
				Teammate:      "worker",
				Kind:          "refute",
				CreatedAt:     time.Now(),
				Reason:        kata.RefuteReasonRiskAccepted,
				ReasonState:   kata.ReasonStateExplicit,
				Evidence:      strings.Repeat("e", kata.MinEvidenceRunes),
				EvidenceValid: true,
			}},
		}},
	}
}

func TestFindingSummaryKataUnavailableAndRerun(t *testing.T) {
	for _, mode := range []string{"nil", "outage", "access", "cancel", "rerun", "document changed", "CI", "passing"} {
		t.Run(mode, func(t *testing.T) {
			s, db, source := findingSummaryFixture(t)
			calls := 0
			s.findingKataReader = func(ctx context.Context, got storage.FindingKataSource) (storage.FindingKataReview, error) {
				calls++
				switch mode {
				case "outage":
					return storage.FindingKataReview{}, errors.New("provider unavailable")
				case "access":
					return storage.FindingKataReview{}, ErrFindingKataAccessDenied
				case "rerun":
					_, err := db.ExecContext(ctx, "UPDATE review_jobs SET status='queued' WHERE id=?", source.JobID)
					if err != nil {
						return storage.FindingKataReview{}, err
					}
				case "document changed":
					_, err := db.ExecContext(ctx, "UPDATE reviews SET structured_output=structured_output || ' ' WHERE job_id=?", source.JobID)
					if err != nil {
						return storage.FindingKataReview{}, err
					}
				}
				return findingSummaryResult(got), nil
			}
			switch mode {
			case "nil":
				s.findingKataReader = nil
			case "CI":
				_, err := db.ExecContext(t.Context(), "UPDATE review_jobs SET source='ci' WHERE id=?", source.JobID)
				require.NoError(t, err)
			case "passing":
				_, err := db.ExecContext(t.Context(), "UPDATE reviews SET verdict_bool=1 WHERE id=(SELECT id FROM reviews WHERE job_id=?)", source.JobID)
				require.NoError(t, err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if mode == "cancel" {
				cancel()
			}
			stats, err := s.findingStats(ctx, storage.SummaryOptions{}, "severity")
			if mode == "access" || mode == "cancel" {
				require.Error(t, err)
				if mode == "access" {
					resp := serveHuma(t, s, http.MethodGet, "/api/summary?findings=true&all=true", nil)
					assert.Equal(t, http.StatusForbidden, resp.Code)
				}
				return
			}
			require.NoError(t, err)
			assert.Zero(t, stats.Total.Refuted)
			if mode == "nil" || mode == "CI" || mode == "passing" {
				assert.Zero(t, calls)
			} else {
				assert.Equal(t, 1, calls)
			}
			if mode == "rerun" || mode == "document changed" {
				assert.Equal(t, 1, stats.Kata.Stale)
			}
			assert.Equal(t, "unavailable", stats.Kata.State)
		})
	}
}

func TestFindingKataReadBudget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var active, peak, calls atomic.Int32
		sources := []storage.FindingKataSource{{ReviewUUID: "a"}, {ReviewUUID: "b"}, {ReviewUUID: "c"}}
		reader := func(ctx context.Context, source storage.FindingKataSource) (storage.FindingKataReview, error) {
			calls.Add(1)
			n := active.Add(1)
			defer active.Add(-1)
			for old := peak.Load(); n > old; old = peak.Load() {
				if peak.CompareAndSwap(old, n) {
					break
				}
			}
			<-ctx.Done()
			return storage.FindingKataReview{}, ctx.Err()
		}
		started := time.Now()
		results, err := readFindingKata(t.Context(), sources, reader)
		require.NoError(t, err)
		a := assert.New(t)
		a.Equal(findingKataReadBudget, time.Since(started))
		a.Len(results, 3)
		a.EqualValues(findingKataMaxConcurrency, peak.Load())
		a.EqualValues(findingKataMaxConcurrency, calls.Load())
		a.Zero(active.Load())
		for _, result := range results {
			a.True(result.Unavailable)
		}
	})
}

func TestFindingKataReadBindsRequestedSource(t *testing.T) {
	source := storage.FindingKataSource{JobID: 1, ReviewUUID: "source-a", Document: "document-a", FindingCount: 1}
	results, err := readFindingKata(t.Context(), []storage.FindingKataSource{source}, func(ctx context.Context, s storage.FindingKataSource) (storage.FindingKataReview, error) {
		return storage.FindingKataReview{Source: storage.FindingKataSource{JobID: 2, ReviewUUID: "source-b", Document: "document-b", FindingCount: 1}, Complete: true}, nil
	})
	require.NoError(t, err)
	require.Len(t, results, 1)
	assert.Equal(t, source, results[0].Source)
	assert.True(t, results[0].Stale)
}
