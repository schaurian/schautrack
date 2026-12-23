package handler

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"

	"schautrack/internal/config"
	"schautrack/internal/database"
	"schautrack/internal/middleware"
	"schautrack/internal/model"
	"schautrack/internal/service"
)

const testAISecret = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

// clearAIEnv blanks every AI_* variable the resolver reads, so a developer's
// own environment cannot decide the outcome.
func clearAIEnv(t *testing.T) {
	t.Helper()
	for _, k := range []string{"AI_PROVIDER", "AI_KEY", "AI_ENDPOINT", "AI_MODEL"} {
		t.Setenv(k, "")
	}
}

// resolveUserAI is the one answer to "can this account run an estimate": the
// estimate handler refuses exactly when it reports a problem, and the
// dashboard's hasAiEnabled (aiKeyState) and v1's ai_estimate flag read it.
func TestResolveUserAI(t *testing.T) {
	str := func(s string) *string { return &s }
	personal := service.EncryptApiKey("sk-personal", testAISecret)

	cases := []struct {
		name       string
		env        map[string]string
		user       model.User
		secret     string
		problem    string // "" = available
		wantKey    string
		wantGlobal bool
	}{
		{name: "nothing configured", problem: "No AI provider configured."},
		{name: "unknown provider", env: map[string]string{"AI_PROVIDER": "bogus", "AI_KEY": "k"}, problem: "Invalid provider"},
		{name: "global key without a model",
			env: map[string]string{"AI_PROVIDER": "openai", "AI_KEY": "k"}, problem: "openai requires AI_MODEL to be configured."},
		{name: "provider without any key",
			env: map[string]string{"AI_PROVIDER": "openai", "AI_MODEL": "m"}, problem: "openai requires an API key."},
		{name: "global key and model",
			env: map[string]string{"AI_PROVIDER": "openai", "AI_KEY": "k", "AI_MODEL": "m"}, wantKey: "k", wantGlobal: true},
		{name: "ollama without an endpoint",
			env: map[string]string{"AI_PROVIDER": "ollama"}, problem: "Ollama requires AI_ENDPOINT to be configured."},
		{name: "keyless ollama runs on the server's account",
			env: map[string]string{"AI_PROVIDER": "ollama", "AI_ENDPOINT": "http://ollama.invalid"}, wantKey: "ollama", wantGlobal: true},
		{name: "personal key, provider and model",
			user:   model.User{PreferredAIProvider: str("claude"), AIKey: &personal, AIModel: str("m")},
			secret: testAISecret, wantKey: "sk-personal"},
		{name: "personal key but no provider chosen",
			user:   model.User{AIKey: &personal, AIModel: str("m")},
			secret: testAISecret, problem: "No AI provider configured."},
		{name: "personal key that does not decrypt",
			user:    model.User{PreferredAIProvider: str("claude"), AIKey: &personal, AIModel: str("m")},
			problem: "claude requires an API key."},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			clearAIEnv(t)
			for k, v := range c.env {
				t.Setenv(k, v)
			}
			setup, problem := resolveUserAI(context.Background(), nil, c.secret, &c.user)
			if problem != c.problem {
				t.Fatalf("problem = %q, want %q", problem, c.problem)
			}
			if problem == "" && (setup.APIKey != c.wantKey || setup.UsingGlobalKey != c.wantGlobal) {
				t.Errorf("key %q global %v, want %q %v", setup.APIKey, setup.UsingGlobalKey, c.wantKey, c.wantGlobal)
			}

			// The dashboard's flag agrees with the endpoint.
			eh := &EntriesHandler{Cfg: &config.Config{AIKeyEncryptSecret: c.secret}}
			if enabled, global := eh.aiKeyState(context.Background(), &c.user); enabled != (c.problem == "") || global != c.wantGlobal {
				t.Errorf("dashboard aiKeyState = %v/%v, want %v/%v", enabled, global, c.problem == "", c.wantGlobal)
			}
		})
	}
}

// TestBarcodeSwitchReachesEveryRoute flips the admin panel's enable_barcode
// (a hot setting) and checks that the session route, the v1 route, /me and
// the dashboard flag all follow it. The routes used to be mounted once at
// boot from ENABLE_BARCODE, so switching barcode off only hid the button.
func TestBarcodeSwitchReachesEveryRoute(t *testing.T) {
	e := newV1Env(t)
	t.Setenv("ENABLE_BARCODE", "")
	settings := database.NewSettingsCache(e.Pool)

	var prev *string
	if err := e.Pool.QueryRow(e.Ctx, `SELECT value FROM admin_settings WHERE key = 'enable_barcode'`).Scan(&prev); err != nil && !errors.Is(err, pgx.ErrNoRows) {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if prev != nil {
			_ = settings.SetAdminSetting(context.Background(), "enable_barcode", *prev)
		} else {
			_, _ = e.Pool.Exec(context.Background(), `DELETE FROM admin_settings WHERE key = 'enable_barcode'`)
		}
	})

	lookups := 0
	lookup := func(w http.ResponseWriter, r *http.Request) {
		lookups++
		JSON(w, http.StatusOK, map[string]any{"ok": true, "name": "Oats", "caloriesPer100g": 370})
	}
	h := &V1Handler{Pool: e.Pool, BuildVersion: "test", Barcode: lookup, BarcodeEnabled: BarcodeEnabledFunc(settings)}
	r := chi.NewRouter()
	r.Mount("/api/v1", h.MountAPIV1(e.Pool))
	r.With(RequireBarcode(settings)).Get("/api/barcode/{code}", lookup)
	e.Router = r
	tok := e.token(service.ScopeFoodsRead)

	entries := &EntriesHandler{Pool: e.Pool, Cfg: &config.Config{}, Settings: settings}
	dashboardFlag := func() bool {
		t.Helper()
		user, err := middleware.GetUserByID(e.Ctx, e.Pool, e.UserID)
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodGet, "/api/dashboard", nil)
		req = req.WithContext(middleware.WithTestUser(e.Ctx, user))
		rec := httptest.NewRecorder()
		entries.Dashboard(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /api/dashboard: %d %s", rec.Code, rec.Body.String())
		}
		var body struct {
			BarcodeEnabled *bool `json:"barcodeEnabled"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || body.BarcodeEnabled == nil {
			t.Fatalf("dashboard has no barcodeEnabled: %v %s", err, rec.Body.String())
		}
		return *body.BarcodeEnabled
	}

	const code = "4006381333931"
	for _, on := range []bool{false, true, false} {
		value := "false"
		if on {
			value = "true"
		}
		if err := settings.SetAdminSetting(e.Ctx, "enable_barcode", value); err != nil {
			t.Fatal(err)
		}
		before := lookups

		v1 := e.get("/api/v1/barcode/"+code, tok)
		session := e.get("/api/barcode/"+code, "")
		if on {
			if v1.Code != http.StatusOK || session.Code != http.StatusOK || lookups != before+2 {
				t.Errorf("enable_barcode=true: v1 %d, session %d, lookups %d; want both 200 and served",
					v1.Code, session.Code, lookups-before)
			}
		} else {
			p := requireProblem(t, v1, http.StatusNotFound)
			if !strings.HasSuffix(p.Type, "/feature-disabled") {
				t.Errorf("v1 problem type = %q, want feature-disabled", p.Type)
			}
			if session.Code != http.StatusNotFound || !strings.Contains(session.Body.String(), `"ok":false`) {
				t.Errorf("session route while off: %d %s, want the legacy 404", session.Code, session.Body.String())
			}
			if lookups != before {
				t.Errorf("a lookup ran while barcode was switched off")
			}
		}
		if got := e.me(tok).Server.Features.Barcode; got != on {
			t.Errorf("enable_barcode=%s: /me features.barcode = %v", value, got)
		}
		if got := dashboardFlag(); got != on {
			t.Errorf("enable_barcode=%s: dashboard barcodeEnabled = %v", value, got)
		}
	}
}

// unreadableBody fails the test when the handler reads the request body.
type unreadableBody struct{ t *testing.T }

func (b unreadableBody) Read([]byte) (int, error) {
	b.t.Error("the request body was read before the feature check")
	return 0, errors.New("unreadable")
}

// TestAIEstimateUnavailableAnswers404 — with no AI env and no settings,
// /me says ai_estimate:false and POST /ai/estimate answers 404
// feature-disabled without reading the photo, and without the idempotency
// wrapper storing the refusal. It used to report true and answer 400
// "openai requires an API key." once the upload had arrived.
func TestAIEstimateUnavailableAnswers404(t *testing.T) {
	e := newV1Env(t)
	clearAIEnv(t)
	// A cache without a pool reads no admin_settings rows: "no settings".
	settings := database.NewSettingsCache(nil)

	estimates := 0
	h := &V1Handler{Pool: e.Pool, BuildVersion: "test",
		AIEstimate: func(w http.ResponseWriter, r *http.Request) {
			estimates++
			JSON(w, http.StatusOK, map[string]any{"ok": true, "calories": 420})
		},
		AIAvailable: AIAvailableFunc(settings, ""),
	}
	r := chi.NewRouter()
	r.Mount("/api/v1", h.MountAPIV1(e.Pool))
	e.Router = r
	tok := e.token(service.ScopeAIEstimate)

	if e.me(tok).Server.Features.AIEstimate {
		t.Error("/me reports ai_estimate:true with no AI provider configured")
	}

	post := func(key string, body interface{ Read([]byte) (int, error) }) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/ai/estimate", body).WithContext(e.Ctx)
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(idempotencyHeader, key)
		rec := httptest.NewRecorder()
		e.Router.ServeHTTP(rec, req)
		return rec
	}

	p := requireProblem(t, post("unavailable-1", unreadableBody{t}), http.StatusNotFound)
	if !strings.HasSuffix(p.Type, "/feature-disabled") {
		t.Errorf("problem type = %q, want feature-disabled", p.Type)
	}
	if estimates != 0 {
		t.Error("the estimate ran with no provider configured")
	}

	// The same key once a provider is configured: a fresh estimate, not a
	// replayed 404.
	t.Setenv("AI_PROVIDER", "ollama")
	t.Setenv("AI_ENDPOINT", "http://ollama.invalid")
	if !e.me(tok).Server.Features.AIEstimate {
		t.Error("/me reports ai_estimate:false with keyless ollama configured")
	}
	if rec := post("unavailable-1", strings.NewReader(`{"image":"data:image/png;base64,AA=="}`)); rec.Code != http.StatusOK || estimates != 1 {
		t.Errorf("configured: status %d, estimates %d; want 200 from the handler (body %s)", rec.Code, estimates, rec.Body.String())
	}
}
