package daemon

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
	"uuid"

	gen "go.kenn.io/kata/pkg/client/generated"

	"go.kenn.io/roborev/internal/kata"
	"go.kenn.io/roborev/internal/storage"
)

// ErrFindingKataAccessDenied marks an explicit Kata authentication/access
// rejection so callers fail closed instead of silently degrading to local counts.
var ErrFindingKataAccessDenied = errors.New("finding context access denied")

const (
	findingKataReadBudget     = 2 * time.Second
	findingKataMaxConcurrency = 2
)

type findingKataReader func(context.Context, storage.FindingKataSource) (storage.FindingKataReview, error)

func (s *Server) findingStats(ctx context.Context, opts storage.SummaryOptions, group string) (*storage.FindingStats, error) {
	stats, err := s.db.GetFindingStats(ctx, opts, group)
	if err != nil {
		return nil, err
	}
	if err := s.enrichFindingStats(ctx, stats); err != nil {
		return nil, err
	}
	return stats, nil
}

func (s *Server) enrichFindingStats(ctx context.Context, stats *storage.FindingStats) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if stats == nil || remoteScoped(ctx) || remoteBrowserPrincipal(ctx) {
		return nil
	}
	sources := stats.KataSources()
	if len(sources) == 0 {
		return nil
	}
	reader, err := s.resolveFindingKataReader(ctx)
	if err != nil {
		return err
	}
	if reader == nil {
		return nil
	}
	results, err := readFindingKata(ctx, sources, reader)
	if err != nil {
		return err
	}
	// The initial read transaction has ended. Re-check current DB state before
	// folding remote replies so a concurrent rerun or document edit cannot bind
	// labels by positional index alone.
	current, err := s.db.GetFindingStats(ctx, stats.QueryOptions(), stats.GroupBy)
	if err != nil {
		return err
	}
	valid := make(map[storage.FindingKataSource]bool, len(sources))
	for _, source := range current.KataSources() {
		valid[source] = true
	}
	for i := range results {
		if !results[i].Unavailable && !valid[results[i].Source] {
			results[i].Stale = true
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	stats.ApplyKata(results)
	return nil
}

func (s *Server) resolveFindingKataReader(ctx context.Context) (findingKataReader, error) {
	if s.findingKataReader != nil {
		return s.findingKataReader, nil
	}
	if s.configWatcher == nil || s.configWatcher.Config() == nil || !s.configWatcher.Config().Integrations.Kata.Enabled {
		return nil, nil
	}
	apiClient, _, err := s.kataAPIClient("")
	if err != nil {
		if errors.Is(err, kata.ErrAuthenticationRequired) {
			return nil, fmt.Errorf("%w: %w", ErrFindingKataAccessDenied, err)
		}
		return nil, nil
	}
	probeCtx, cancel := context.WithTimeout(ctx, findingKataReadBudget)
	defer cancel()
	if _, err := apiClient.EnsurePublicationSchema(probeCtx); err != nil {
		if errors.Is(err, kata.ErrAuthenticationRequired) {
			return nil, fmt.Errorf("%w: %w", ErrFindingKataAccessDenied, err)
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, nil
	}
	return func(readCtx context.Context, source storage.FindingKataSource) (storage.FindingKataReview, error) {
		return s.readLiveFindingKata(readCtx, apiClient, source)
	}, nil
}

func (s *Server) readLiveFindingKata(
	ctx context.Context,
	apiClient *kata.APIClient,
	source storage.FindingKataSource,
) (storage.FindingKataReview, error) {
	reviewID, err := uuid.Parse(source.ReviewUUID) //nolint:forbidigo // Storage finding review UUID string boundary.
	if err != nil {
		return storage.FindingKataReview{Source: source, Stale: true}, nil
	}
	localState, err := s.db.GetReviewKataPublicationByUUID(ctx, source.JobID, reviewID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return storage.FindingKataReview{Source: source, Stale: true}, nil
		}
		return storage.FindingKataReview{Source: source, Unavailable: true}, err
	}

	var shown *gen.ShowIssueResponseBody
	if localState.IssueUID != "" {
		shown, err = apiClient.ShowIssueByUID(ctx, localState.IssueUID)
		if err != nil {
			if errors.Is(err, kata.ErrNotFound) {
				return storage.FindingKataReview{Source: source, Complete: true, ReadAt: s.currentKataTime()}, nil
			}
			if errors.Is(err, kata.ErrAuthenticationRequired) {
				return storage.FindingKataReview{}, fmt.Errorf("%w: %w", ErrFindingKataAccessDenied, err)
			}
			return storage.FindingKataReview{}, err
		}
	} else {
		found, findErr := apiClient.FindReviewIssue(ctx, reviewID)
		if findErr != nil {
			if errors.Is(findErr, kata.ErrAuthenticationRequired) {
				return storage.FindingKataReview{}, fmt.Errorf("%w: %w", ErrFindingKataAccessDenied, findErr)
			}
			return storage.FindingKataReview{}, findErr
		}
		if found == nil {
			return storage.FindingKataReview{Source: source, Complete: true, ReadAt: s.currentKataTime()}, nil
		}
		shown, err = apiClient.ShowIssueByUID(ctx, found.UID)
		if err != nil {
			if errors.Is(err, kata.ErrNotFound) {
				return storage.FindingKataReview{Source: source, Complete: true, ReadAt: s.currentKataTime()}, nil
			}
			if errors.Is(err, kata.ErrAuthenticationRequired) {
				return storage.FindingKataReview{}, fmt.Errorf("%w: %w", ErrFindingKataAccessDenied, err)
			}
			return storage.FindingKataReview{}, err
		}
	}

	readAt := s.currentKataTime()
	if raw, ok := shown.Issue.Metadata[kata.MetaReviewUUID].(string); ok && raw != "" && !strings.EqualFold(raw, source.ReviewUUID) {
		return storage.FindingKataReview{Source: source, Stale: true, ReadAt: readAt}, nil
	}
	truncated := shown.CommentsTruncated != nil && *shown.CommentsTruncated
	analysis := kata.AnalyzeThread(reviewID, source.FindingCount, shown.Issue, shown.Comments, truncated)
	if analysis.Truncated {
		return storage.FindingKataReview{Source: source, Complete: false, ReadAt: readAt}, nil
	}
	if analysis.FindingCount != source.FindingCount {
		return storage.FindingKataReview{Source: source, Stale: true, ReadAt: readAt}, nil
	}

	findings := make([]storage.FindingKataFinding, 0, len(analysis.Roots))
	for _, root := range analysis.Roots {
		if root.State == "missing" {
			continue
		}
		versionValid := root.State == "complete" && root.UID != ""
		replies := make([]storage.FindingKataReply, 0, len(root.Replies))
		for _, rep := range root.Replies {
			decoded := kata.DecodeCommentBody(rep.Kind, rep.Body)
			replies = append(replies, storage.FindingKataReply{
				UID:           rep.UID,
				TargetUID:     rep.ReplyToUID,
				Author:        rep.Author,
				Teammate:      rep.Teammate,
				Kind:          rep.Kind,
				CreatedAt:     rep.CreatedAt,
				Reason:        decoded.Reason,
				ReasonState:   decoded.ReasonState,
				Evidence:      decoded.Evidence,
				EvidenceValid: decoded.EvidenceValid,
				Edited:        rep.EditedAt != nil,
			})
		}
		findings = append(findings, storage.FindingKataFinding{
			Index:        root.Position,
			RootUID:      root.UID,
			VersionValid: versionValid,
			Replies:      replies,
		})
	}
	return storage.FindingKataReview{
		Source:   source,
		Complete: true,
		ReadAt:   readAt,
		Findings: findings,
	}, nil
}

// readFindingKata applies one shared budget and bounded concurrency across the
// whole invocation. Workers honor cancellation and are joined before return so
// timeouts or explicit access failures leave no orphaned requests.
func readFindingKata(ctx context.Context, sources []storage.FindingKataSource, reader findingKataReader) ([]storage.FindingKataReview, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	budget, cancel := context.WithTimeout(ctx, findingKataReadBudget)
	defer cancel()
	seen := make(map[string]bool, len(sources))
	unique := make([]storage.FindingKataSource, 0, len(sources))
	for _, source := range sources {
		if !seen[source.ReviewUUID] {
			seen[source.ReviewUUID] = true
			unique = append(unique, source)
		}
	}
	results := make([]storage.FindingKataReview, len(unique))
	jobs := make(chan int, len(unique))
	for i, source := range unique {
		results[i] = storage.FindingKataReview{Source: source, Unavailable: true}
		jobs <- i
	}
	close(jobs)
	var wg sync.WaitGroup
	var accessErr error
	var mu sync.Mutex
	for range min(findingKataMaxConcurrency, len(unique)) {
		wg.Go(func() {
			for i := range jobs {
				if budget.Err() != nil {
					return
				}
				result, err := reader(budget, unique[i])
				if errors.Is(err, ErrFindingKataAccessDenied) {
					mu.Lock()
					accessErr = err
					mu.Unlock()
					cancel()
					return
				}
				if err == nil && budget.Err() == nil {
					if result.Source != unique[i] {
						result.Source = unique[i]
						result.Stale = true
					}
					results[i] = result
				}
			}
		})
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if accessErr != nil {
		return nil, accessErr
	}
	return results, nil
}
