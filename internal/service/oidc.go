package service

import (
	"context"
	"encoding/json"

	"github.com/jackc/pgx/v5/pgxpool"
)

// OIDCAccount is one linked SSO identity. GET /api/settings sends these as
// `oidcAccounts`, and the web client unlinks by `id` — without the tags the keys
// were "ID", "Provider", …, the client read `id` as undefined, and every web
// unlink failed with 400 "Invalid request."
type OIDCAccount struct {
	ID        int    `json:"id"`
	UserID    int    `json:"userId"`
	Provider  string `json:"provider"`
	Subject   string `json:"subject"`
	Email     string `json:"email"`
	CreatedAt string `json:"createdAt,omitempty"`
}

// oidcAccountWire is what OIDCAccount marshals to: the lower-case keys the web
// client reads, plus the capitalized keys every server up to v2.11.4 sent
// (the untagged Go field names, CreatedAt always present).
//
// The capitalized half is for installed Android apps: 0.8.0 through 0.9.1
// decode each account with a required "ID" and crash on the Account screen for
// every SSO-linked user when it is missing. Newer apps read either spelling.
// Keep both until those app versions have aged out of use; then drop the
// Legacy* fields and TestOIDCAccountJSONKeys' legacy half together.
type oidcAccountWire struct {
	ID        int    `json:"id"`
	UserID    int    `json:"userId"`
	Provider  string `json:"provider"`
	Subject   string `json:"subject"`
	Email     string `json:"email"`
	CreatedAt string `json:"createdAt,omitempty"`

	LegacyID        int    `json:"ID"`
	LegacyUserID    int    `json:"UserID"`
	LegacyProvider  string `json:"Provider"`
	LegacySubject   string `json:"Subject"`
	LegacyEmail     string `json:"Email"`
	LegacyCreatedAt string `json:"CreatedAt"`
}

// MarshalJSON emits both key spellings; see oidcAccountWire. A value receiver,
// so an OIDCAccount marshals the same whether it is reached by value or pointer.
func (a OIDCAccount) MarshalJSON() ([]byte, error) {
	return json.Marshal(oidcAccountWire{
		ID: a.ID, UserID: a.UserID, Provider: a.Provider, Subject: a.Subject, Email: a.Email, CreatedAt: a.CreatedAt,
		LegacyID: a.ID, LegacyUserID: a.UserID, LegacyProvider: a.Provider, LegacySubject: a.Subject,
		LegacyEmail: a.Email, LegacyCreatedAt: a.CreatedAt,
	})
}

func FindOIDCAccount(ctx context.Context, pool *pgxpool.Pool, provider, subject string) (*OIDCAccount, error) {
	var a OIDCAccount
	err := pool.QueryRow(ctx,
		"SELECT id, user_id, provider, subject, email FROM user_oidc_accounts WHERE provider = $1 AND subject = $2",
		provider, subject).Scan(&a.ID, &a.UserID, &a.Provider, &a.Subject, &a.Email)
	if err != nil {
		return nil, err
	}
	return &a, nil
}

func CreateOIDCAccount(ctx context.Context, pool *pgxpool.Pool, userID int, provider, subject, email string) error {
	_, err := pool.Exec(ctx,
		"INSERT INTO user_oidc_accounts (user_id, provider, subject, email) VALUES ($1, $2, $3, $4) ON CONFLICT (provider, subject) DO NOTHING",
		userID, provider, subject, email)
	return err
}

func ListOIDCAccounts(ctx context.Context, pool *pgxpool.Pool, userID int) ([]OIDCAccount, error) {
	rows, err := pool.Query(ctx,
		"SELECT id, user_id, provider, subject, COALESCE(email, '') FROM user_oidc_accounts WHERE user_id = $1 ORDER BY created_at", userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var accounts []OIDCAccount
	for rows.Next() {
		var a OIDCAccount
		if err := rows.Scan(&a.ID, &a.UserID, &a.Provider, &a.Subject, &a.Email); err != nil {
			return nil, err
		}
		accounts = append(accounts, a)
	}
	return accounts, nil
}

func CountOIDCAccounts(ctx context.Context, pool *pgxpool.Pool, userID int) (int, error) {
	var count int
	err := pool.QueryRow(ctx,
		"SELECT count(*) FROM user_oidc_accounts WHERE user_id = $1", userID).Scan(&count)
	return count, err
}
