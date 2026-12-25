package handler

import (
	"bufio"
	"fmt"
	"net"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"

	"schautrack/internal/config"
	"schautrack/internal/middleware"
	"schautrack/internal/service"
	"schautrack/internal/session"
)

type capturedMail struct {
	to   []string
	data string
}

// captureSMTP runs a minimal SMTP server that accepts every message and hands
// each one to the returned channel.
func captureSMTP(t *testing.T) (*config.Config, <-chan capturedMail) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	mails := make(chan capturedMail, 8)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				r := bufio.NewReader(c)
				reply := func(s string) { fmt.Fprintf(c, "%s\r\n", s) }
				reply("220 test")
				var m capturedMail
				for {
					line, err := r.ReadString('\n')
					if err != nil {
						return
					}
					cmd := strings.ToUpper(strings.TrimSpace(line))
					switch {
					case strings.HasPrefix(cmd, "EHLO"), strings.HasPrefix(cmd, "HELO"):
						reply("250 test")
					case strings.HasPrefix(cmd, "RCPT TO:"):
						m.to = append(m.to, strings.Trim(strings.TrimSpace(line)[len("RCPT TO:"):], "<> "))
						reply("250 ok")
					case cmd == "DATA":
						reply("354 go")
						var b strings.Builder
						for {
							l, err := r.ReadString('\n')
							if err != nil {
								return
							}
							if l == ".\r\n" || l == ".\n" {
								break
							}
							b.WriteString(l)
						}
						m.data = b.String()
						mails <- m
						m = capturedMail{}
						reply("250 queued")
					case cmd == "QUIT":
						reply("221 bye")
						return
					default:
						reply("250 ok")
					}
				}
			}(conn)
		}
	}()
	return &config.Config{
		SMTPHost:     "127.0.0.1",
		SMTPPort:     ln.Addr().(*net.TCPAddr).Port,
		SMTPFrom:     "noreply@example.org",
		SupportEmail: "help@example.org",
	}, mails
}

// TestEmailChangeNotifiesOldAddress: confirming an email change tells the old
// address, with the new one masked, no code and no link; a wrong code sends
// nothing.
func TestEmailChangeNotifiesOldAddress(t *testing.T) {
	ctx, pool := inviteTestPool(t)
	store := session.NewStore(pool)
	smtpCfg, mails := captureSMTP(t)

	const oldEmail = "notice-old@example.org"
	const newEmail = "nina.notice-new@example.org"
	uid := seedCodeUser(t, ctx, pool, oldEmail, true)
	if _, err := pool.Exec(ctx, `INSERT INTO email_verification_tokens (user_id, token, expires_at, new_email) VALUES ($1, '482913', NOW() + interval '30 min', $2)`, uid, newEmail); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pool.Exec(ctx, `DELETE FROM users WHERE email = $1`, newEmail) })
	sid := "email-change-notice"
	seedCodeSession(t, ctx, pool, sid, map[string]any{"userId": uid, "pendingEmailChange": newEmail, "pendingEmailChangeCreatedAt": float64(time.Now().Unix())})

	ah := &AuthHandler{Pool: pool, SessionStore: store, Email: service.NewEmailService(smtpCfg), Cfg: &config.Config{}}
	h := session.Middleware(store)(middleware.AttachUser(pool)(middleware.RequireLogin(http.HandlerFunc(ah.EmailChangeVerify))))

	// A wrong code changes nothing and mails nothing.
	if r := postConcurrently(h, "/settings/email/verify", sid, []string{`{"code":"000000"}`})[0]; r.status != http.StatusBadRequest {
		t.Fatalf("wrong code: got %d %s, want 400", r.status, r.body)
	}
	select {
	case m := <-mails:
		t.Fatalf("a wrong code sent mail to %v", m.to)
	case <-time.After(300 * time.Millisecond):
	}

	if r := postConcurrently(h, "/settings/email/verify", sid, []string{`{"code":"482913"}`})[0]; r.status != http.StatusOK {
		t.Fatalf("right code: got %d %s, want 200", r.status, r.body)
	}
	var m capturedMail
	select {
	case m = <-mails:
	case <-time.After(5 * time.Second):
		t.Fatal("no notice was sent after the email change")
	}
	if len(m.to) != 1 || !strings.EqualFold(m.to[0], oldEmail) {
		t.Fatalf("notice went to %v, want only the old address %s", m.to, oldEmail)
	}
	if !strings.Contains(m.data, "n***@example.org") {
		t.Errorf("notice does not name the masked new address n***@example.org:\n%s", m.data)
	}
	if strings.Contains(m.data, newEmail) {
		t.Errorf("notice carries the full new address %s:\n%s", newEmail, m.data)
	}
	if strings.Contains(m.data, "482913") {
		t.Errorf("notice carries the verification code:\n%s", m.data)
	}
	if regexp.MustCompile(`(?i)https?://|href=`).MatchString(m.data) {
		t.Errorf("notice carries a link:\n%s", m.data)
	}
	if !strings.Contains(m.data, "help@example.org") {
		t.Errorf("notice does not name SUPPORT_EMAIL:\n%s", m.data)
	}
}

// TestEmailChangeSucceedsWhenTheNoticeCannotBeSent: the change is committed
// before the notice, so a dead mail server must not turn it into an error.
func TestEmailChangeSucceedsWhenTheNoticeCannotBeSent(t *testing.T) {
	ctx, pool := inviteTestPool(t)
	store := session.NewStore(pool)

	const oldEmail = "notice-dead-old@example.org"
	const newEmail = "notice-dead-new@example.org"
	uid := seedCodeUser(t, ctx, pool, oldEmail, true)
	if _, err := pool.Exec(ctx, `INSERT INTO email_verification_tokens (user_id, token, expires_at, new_email) VALUES ($1, '391827', NOW() + interval '30 min', $2)`, uid, newEmail); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pool.Exec(ctx, `DELETE FROM users WHERE email = $1`, newEmail) })
	sid := "email-change-notice-dead"
	seedCodeSession(t, ctx, pool, sid, map[string]any{"userId": uid, "pendingEmailChange": newEmail, "pendingEmailChangeCreatedAt": float64(time.Now().Unix())})

	ah := &AuthHandler{Pool: pool, SessionStore: store, Email: codeTestSMTP(), Cfg: &config.Config{}}
	h := session.Middleware(store)(middleware.AttachUser(pool)(middleware.RequireLogin(http.HandlerFunc(ah.EmailChangeVerify))))
	if r := postConcurrently(h, "/settings/email/verify", sid, []string{`{"code":"391827"}`})[0]; r.status != http.StatusOK {
		t.Fatalf("got %d %s, want 200 with the mail server down", r.status, r.body)
	}
	var got string
	if err := pool.QueryRow(ctx, `SELECT email FROM users WHERE id = $1`, uid).Scan(&got); err != nil || got != newEmail {
		t.Fatalf("email = %q (%v), want %q", got, err, newEmail)
	}
}
