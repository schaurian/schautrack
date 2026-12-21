package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Account-link writes, shared by the session settings handlers and /api/v1.
//
// They return typed errors and never write a response or broadcast: each
// surface maps the errors to its own envelope (the session's {ok,error} JSON,
// v1's problem+json) and fires the broker events itself, so the two surfaces
// cannot drift apart on WHAT happens while each keeps its own wire format.

// MaxLinks caps the accepted links an account can hold, in either direction.
const MaxLinks = 10

// The link-write errors. The session surface words each case differently, so
// the variants are distinct values; the ones v1 treats alike wrap a common
// sentinel, so errors.Is(err, ErrAlreadyLinked) and errors.Is(err,
// ErrLinkLimit) match the whole family.
var (
	// ErrNoSuchAccount: no account has that email.
	ErrNoSuchAccount = errors.New("no account has that email")
	// ErrSelfLink: an account cannot link to itself.
	ErrSelfLink = errors.New("an account cannot link to itself")

	// ErrAlreadyLinked: the two accounts are linked already. The two pending
	// variants below wrap it.
	ErrAlreadyLinked = errors.New("the accounts are already linked")
	// ErrRequestPending: the caller already asked this account.
	ErrRequestPending = fmt.Errorf("%w: a request from you is pending", ErrAlreadyLinked)
	// ErrRequestIncoming: this account already asked the caller.
	ErrRequestIncoming = fmt.Errorf("%w: a request to you is pending", ErrAlreadyLinked)

	// ErrLinkLimit: the caller has MaxLinks accepted links.
	ErrLinkLimit = errors.New("link limit reached")
	// ErrPartnerLinkLimit: the other account has MaxLinks accepted links.
	ErrPartnerLinkLimit = fmt.Errorf("%w by the other account", ErrLinkLimit)

	// ErrLinkNotFound: no such link or request involving the caller, in the
	// state the operation needs. Someone else's id is indistinguishable from
	// a missing one on purpose.
	ErrLinkNotFound = errors.New("link not found")
)

// linkLockNamespace is the classid used for the transaction-scoped advisory
// locks taken by the account-link mutations ("link" in ASCII).
const linkLockNamespace = int32(0x6C696E6B)

// countAcceptedLinksSQL counts a user's accepted links in either direction.
const countAcceptedLinksSQL = "SELECT COUNT(*) FROM account_links WHERE status = 'accepted' AND (requester_id = $1 OR target_id = $1)"

// LinkLockOrder returns the two user IDs as advisory-lock keys in canonical
// (ascending) order. Every link mutation on the same pair must acquire the
// locks in this order so concurrent transactions cannot deadlock.
func LinkLockOrder(a, b int) (first, second int32) {
	if a > b {
		a, b = b, a
	}
	// User ids come from a SERIAL (int4) key, so narrowing them back to
	// int32 cannot overflow (the same reasoning .golangci.yml records for
	// the handler this moved from).
	return int32(a), int32(b) //nolint:gosec // G115: SERIAL ids fit int4
}

// lockLinkPair takes a transaction-scoped advisory lock for each of the two
// users involved in a link mutation, in canonical order. This serializes all
// concurrent link requests/acceptances touching either user, making the
// check-then-insert MaxLinks and duplicate-pair checks safe at READ COMMITTED
// without any schema change. The locks are released automatically on
// commit/rollback.
func lockLinkPair(ctx context.Context, tx pgx.Tx, a, b int) error {
	first, second := LinkLockOrder(a, b)
	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1::int4, $2::int4)", linkLockNamespace, first); err != nil {
		return err
	}
	if second == first {
		return nil
	}
	_, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1::int4, $2::int4)", linkLockNamespace, second)
	return err
}

// checkLinkSlots fails when either account is at MaxLinks.
func checkLinkSlots(ctx context.Context, tx pgx.Tx, userID, otherID int) error {
	var mine, theirs int
	if err := tx.QueryRow(ctx, countAcceptedLinksSQL, userID).Scan(&mine); err != nil {
		return err
	}
	if mine >= MaxLinks {
		return ErrLinkLimit
	}
	if err := tx.QueryRow(ctx, countAcceptedLinksSQL, otherID).Scan(&theirs); err != nil {
		return err
	}
	if theirs >= MaxLinks {
		return ErrPartnerLinkLimit
	}
	return nil
}

// SentLinkRequest is a request RequestLink created.
type SentLinkRequest struct {
	ID          int
	TargetID    int
	TargetEmail string
	CreatedAt   time.Time
}

// RequestLink asks the account with that email (case-insensitive) to link with
// userID. The caller has trimmed the email and rejected an empty one.
func RequestLink(ctx context.Context, pool *pgxpool.Pool, userID int, email string) (SentLinkRequest, error) {
	var out SentLinkRequest
	err := pool.QueryRow(ctx, "SELECT id, email FROM users WHERE LOWER(email) = LOWER($1)", email).
		Scan(&out.TargetID, &out.TargetEmail)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return out, ErrNoSuchAccount
		}
		return out, err
	}
	if out.TargetID == userID {
		return out, ErrSelfLink
	}

	// The duplicate-pair and MaxLinks checks below are check-then-insert, so
	// they run inside a transaction holding per-user advisory locks: without
	// them, two users requesting each other simultaneously could create two
	// pending rows, and concurrent requests/accepts could exceed MaxLinks.
	tx, err := pool.Begin(ctx)
	if err != nil {
		return out, err
	}
	defer tx.Rollback(ctx)

	if err := lockLinkPair(ctx, tx, userID, out.TargetID); err != nil {
		return out, err
	}

	// Check existing link. The $n::int casts matter: without them Postgres
	// cannot infer the parameter types inside LEAST()/GREATEST(), falls back
	// to text, and the whole statement fails with "operator does not exist:
	// integer = text".
	var status string
	var requesterID int
	err = tx.QueryRow(ctx, `
		SELECT status, requester_id FROM account_links
		WHERE LEAST(requester_id, target_id) = LEAST($1::int, $2::int)
			AND GREATEST(requester_id, target_id) = GREATEST($1::int, $2::int) LIMIT 1`,
		userID, out.TargetID).Scan(&status, &requesterID)
	switch {
	case err == nil:
		switch {
		case status == "accepted":
			return out, ErrAlreadyLinked
		case requesterID == userID:
			return out, ErrRequestPending
		default:
			return out, ErrRequestIncoming
		}
	case !errors.Is(err, pgx.ErrNoRows):
		// a real statement error poisons the transaction — bail out
		return out, err
	}

	if err := checkLinkSlots(ctx, tx, userID, out.TargetID); err != nil {
		return out, err
	}

	if err := tx.QueryRow(ctx,
		"INSERT INTO account_links (requester_id, target_id, status) VALUES ($1, $2, 'pending') RETURNING id, created_at",
		userID, out.TargetID).Scan(&out.ID, &out.CreatedAt); err != nil {
		return out, err
	}
	return out, tx.Commit(ctx)
}

// RespondLink accepts or declines the pending request requestID. Only the
// request's TARGET may answer it: for anyone else, the requester included, it
// is ErrLinkNotFound. It returns the requester's id.
func RespondLink(ctx context.Context, pool *pgxpool.Pool, userID, requestID int, accept bool) (int, error) {
	var requesterID, targetID int
	err := pool.QueryRow(ctx,
		"SELECT requester_id, target_id FROM account_links WHERE id = $1 AND status = 'pending' LIMIT 1",
		requestID).Scan(&requesterID, &targetID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return 0, ErrLinkNotFound
		}
		return 0, err
	}
	if targetID != userID {
		return 0, ErrLinkNotFound
	}

	if !accept {
		// status = 'pending' guard: the pending check above ran outside any
		// transaction, so an accept from another tab (or v1) may have committed
		// since. Without the guard, the "decline" deleted that ACCEPTED link
		// and still answered success.
		tag, err := pool.Exec(ctx,
			"DELETE FROM account_links WHERE id = $1 AND target_id = $2 AND status = 'pending'",
			requestID, userID)
		if err != nil {
			return 0, err
		}
		if tag.RowsAffected() == 0 {
			return 0, ErrLinkNotFound
		}
		return requesterID, nil
	}

	tx, err := pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback(ctx)

	// Serialize against concurrent link mutations touching either user, so
	// the check-then-update below cannot exceed MaxLinks.
	if err := lockLinkPair(ctx, tx, userID, requesterID); err != nil {
		return 0, err
	}
	if err := checkLinkSlots(ctx, tx, userID, requesterID); err != nil {
		return 0, err
	}

	// status = 'pending' guard: the row was read before the transaction
	// began, so a concurrent accept/decline may have consumed it already.
	tag, err := tx.Exec(ctx,
		"UPDATE account_links SET status = 'accepted', updated_at = NOW() WHERE id = $1 AND status = 'pending'",
		requestID)
	if err != nil {
		return 0, err
	}
	if tag.RowsAffected() == 0 {
		return 0, ErrLinkNotFound
	}
	return requesterID, tx.Commit(ctx)
}

// RemovedLink describes the row RemoveLink deleted.
type RemovedLink struct {
	ID          int
	Status      string // "accepted" or "pending", as it was before the delete
	RequesterID int
	TargetID    int
}

// OtherID returns the party that is not userID.
func (l RemovedLink) OtherID(userID int) int {
	if l.RequesterID == userID {
		return l.TargetID
	}
	return l.RequesterID
}

// Link states RemoveLink can be limited to. LinkAnyStatus removes either.
const (
	LinkAnyStatus = ""
	LinkPending   = "pending"
	LinkAccepted  = "accepted"
)

// RemoveLink deletes link linkID if userID is either party and, unless status
// is LinkAnyStatus, the link is in that state. The row id is both a request's
// id and a link's id, so the v1 surface pins the state: deleting a request
// must not unlink an accepted link that happens to share the number space.
func RemoveLink(ctx context.Context, pool *pgxpool.Pool, userID, linkID int, status string) (RemovedLink, error) {
	var out RemovedLink
	err := pool.QueryRow(ctx, `
		DELETE FROM account_links
		WHERE id = $1 AND (requester_id = $2 OR target_id = $2) AND ($3 = '' OR status = $3)
		RETURNING id, status, requester_id, target_id`,
		linkID, userID, status).Scan(&out.ID, &out.Status, &out.RequesterID, &out.TargetID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return out, ErrLinkNotFound
		}
		return out, err
	}
	return out, nil
}

// AcceptedLinkID returns the id of the accepted link between userID and
// otherID, or ErrLinkNotFound.
func AcceptedLinkID(ctx context.Context, pool *pgxpool.Pool, userID, otherID int) (int, error) {
	var id int
	err := pool.QueryRow(ctx, `
		SELECT id FROM account_links
		WHERE status = 'accepted'
			AND ((requester_id = $1 AND target_id = $2) OR (requester_id = $2 AND target_id = $1))`,
		userID, otherID).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, ErrLinkNotFound
	}
	return id, err
}

// SetLinkLabel sets userID's own label for accepted link linkID; nil clears
// it. It returns the stored label.
func SetLinkLabel(ctx context.Context, pool *pgxpool.Pool, userID, linkID int, label *string) (*string, error) {
	var stored *string
	err := pool.QueryRow(ctx, `
		UPDATE account_links
		SET requester_label = CASE WHEN requester_id = $3 THEN $1 ELSE requester_label END,
			target_label = CASE WHEN target_id = $3 THEN $1 ELSE target_label END,
			updated_at = NOW()
		WHERE id = $2 AND status = 'accepted' AND ($3 = requester_id OR $3 = target_id)
		RETURNING CASE WHEN requester_id = $3 THEN requester_label ELSE target_label END`,
		label, linkID, userID).Scan(&stored)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrLinkNotFound
	}
	return stored, err
}

// SetLinkShares writes what userID shares with the other side of accepted
// link linkID — only the caller's own direction, never the partner's. With
// merge false the categories replace the stored map (the session's toggle
// form sends all of them); with merge true only the given categories change.
// It returns the caller's full, sanitized share map and the other party's id.
func SetLinkShares(ctx context.Context, pool *pgxpool.Pool, userID, linkID int, shares map[string]bool, merge bool) (map[string]bool, int, error) {
	if merge {
		// Unknown categories are dropped, but absent ones stay absent so the
		// merge leaves them alone.
		filtered := make(map[string]bool, len(shares))
		for _, c := range ShareCategories {
			if v, ok := shares[c]; ok {
				filtered[c] = v
			}
		}
		shares = filtered
	} else {
		shares = SanitizeShareMap(shares)
	}
	sharesJSON, err := json.Marshal(shares)
	if err != nil {
		return nil, 0, err
	}

	var saved []byte
	var otherID int
	err = pool.QueryRow(ctx, `
		UPDATE account_links
		SET requester_shares = CASE WHEN requester_id = $3
				THEN (CASE WHEN $4 THEN COALESCE(requester_shares, '{}'::jsonb) ELSE '{}'::jsonb END) || $1::jsonb
				ELSE requester_shares END,
			target_shares = CASE WHEN target_id = $3
				THEN (CASE WHEN $4 THEN COALESCE(target_shares, '{}'::jsonb) ELSE '{}'::jsonb END) || $1::jsonb
				ELSE target_shares END,
			updated_at = NOW()
		WHERE id = $2 AND status = 'accepted' AND ($3 = requester_id OR $3 = target_id)
		RETURNING CASE WHEN requester_id = $3 THEN requester_shares ELSE target_shares END,
			CASE WHEN requester_id = $3 THEN target_id ELSE requester_id END`,
		sharesJSON, linkID, userID, merge).Scan(&saved, &otherID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, 0, ErrLinkNotFound
		}
		return nil, 0, err
	}
	return decodeShareMap(saved), otherID, nil
}
