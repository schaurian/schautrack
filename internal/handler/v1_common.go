package handler

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"reflect"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"schautrack/internal/apierr"
	"schautrack/internal/middleware"
	"schautrack/internal/model"
	"schautrack/internal/service"
)

// --- Response shapes ------------------------------------------------------

// v1List is the envelope for every collection endpoint.
//
// Collections are wrapped and single resources are not. The wrapper exists so
// pagination metadata has somewhere to live and so a collection can grow one
// later without a breaking change; a single resource has no such need, and
// wrapping it would only add a level of indirection to every client.
type v1List[T any] struct {
	Data []T `json:"data"`

	// HasMore and NextCursor are present on paginated collections only.
	HasMore    *bool   `json:"has_more,omitempty"`
	NextCursor *string `json:"next_cursor,omitempty"`
}

// writeV1 emits a JSON response. Unlike the legacy JSON helper it writes no
// {"ok": true} envelope: on the v1 surface the status code carries that.
func writeV1(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if body == nil {
		return
	}
	if err := json.NewEncoder(w).Encode(body); err != nil {
		slog.Error("failed to encode v1 response", "error", err)
	}
}

// noContent completes a successful mutation that has nothing to return.
func noContent(w http.ResponseWriter) { w.WriteHeader(http.StatusNoContent) }

// --- Optional: absent vs. null vs. present --------------------------------

// Optional distinguishes the three states a field can be in inside a PATCH
// body: absent (leave alone), explicitly null (clear it), or present with a
// value (set it).
//
// A `**T` field does NOT achieve this, despite looking like it should:
// encoding/json unmarshals an explicit `null` into a pointer by setting that
// pointer to nil, which is byte-for-byte the same result as the key being
// absent. So `{"protein_g": null}` and `{}` become indistinguishable and
// "clear this macro" silently turns into "change nothing".
//
// Implementing json.Unmarshaler fixes it, because encoding/json calls
// UnmarshalJSON for an explicit null (passing the literal bytes "null") and
// does not call it at all when the key is missing. Set is therefore true only
// in the two present cases.
type Optional[T any] struct {
	// Set reports whether the key appeared in the body at all.
	Set bool
	// Value is nil when the key appeared with a null value.
	Value *T
}

func (o *Optional[T]) UnmarshalJSON(data []byte) error {
	o.Set = true
	if string(data) == "null" {
		o.Value = nil
		return nil
	}
	var v T
	if err := json.Unmarshal(data, &v); err != nil {
		return err
	}
	o.Value = &v
	return nil
}

// MarshalJSON is provided for completeness so a struct carrying Optional
// fields can round-trip in tests.
func (o Optional[T]) MarshalJSON() ([]byte, error) {
	if !o.Set || o.Value == nil {
		return []byte("null"), nil
	}
	return json.Marshal(*o.Value)
}

// --- Request parsing ------------------------------------------------------

// maxV1Body caps a v1 request body at 1 MB. The global limit is 15 MB to allow
// photo uploads and account imports on the legacy surface; nothing in v1 takes
// a payload remotely that size, so it gets a tighter bound of its own.
const maxV1Body = 1 << 20

// decodeV1 reads a JSON body into dst, requiring it to be a single JSON object
// and rejecting unknown fields.
//
// DisallowUnknownFields is the deliberate choice here. A public API that
// silently ignores `{"calorie": 500}` (note the typo) hands the caller a
// success response and drops their data. Failing with a message naming the
// unknown field turns a silent data-loss bug into an obvious 400.
//
// It decodes in two passes, which looks redundant and is not. Decoding the
// body straight into dst cannot distinguish a bare `null` from `{}`:
// encoding/json treats a top-level null literal as "leave the destination
// alone", so Decode returns no error, dst stays zero-valued, and the handler
// runs as though the caller had sent an empty object. On the PUT-replace
// endpoints a zero-valued struct is a destructive instruction — `Content: ""`
// on PUT /notes/{date} means "delete this note" — so a body carrying no
// instruction at all deleted a note and returned 200. That is the same silent
// data loss DisallowUnknownFields exists to prevent, so a top-level value that
// is not an object is refused before dst is ever touched.
func decodeV1(w http.ResponseWriter, r *http.Request, dst any) *apierr.Problem {
	if r.Body == nil {
		return apierr.BadRequest("A JSON request body is required.")
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxV1Body))

	// Pass 1 reads the body as an uninterpreted value. This is where the size
	// limit and JSON syntax are enforced — both have to win over the shape
	// check below, because a body that cannot be read has no shape to report.
	var raw json.RawMessage
	if err := dec.Decode(&raw); err != nil {
		return decodeV1Problem(err)
	}

	// Decode strips leading whitespace, so raw starts at the value itself. An
	// array, string, number, boolean or null gets the same 400 as the
	// multi-value case below: the caller sent something that is not a request
	// body for this endpoint, and saying which shape was expected is the only
	// actionable thing to tell them.
	if len(raw) == 0 || raw[0] != '{' {
		return apierr.BadRequest("The request body must be a JSON object.")
	}

	// A NUL byte in any string is refused here rather than by Postgres (#378).
	//
	// `"a\u0000b"` is valid JSON and encoding/json decodes it to a Go string
	// holding a NUL. Postgres TEXT cannot store one, so the INSERT failed with
	// SQLSTATE 22021 and dbFail turned that into a 500 — ten error paths across
	// five handlers answering "internal server error" for a request that is
	// entirely the caller's fault.
	//
	// Checked on the raw bytes, which is both the cheapest and the most complete
	// place: a literal NUL cannot appear unescaped in valid JSON (it is a control
	// character, and encoding/json rejects it), so the \u0000 escape is the only
	// spelling that reaches a decoded string. One scan here covers every field of
	// every v1 endpoint, present and future, without each handler remembering.
	if bytes.Contains(raw, []byte(`\u0000`)) {
		return apierr.BadRequest("Text fields cannot contain NUL characters.")
	}

	// Pass 2 fills dst from the object. It runs over the bytes pass 1 already
	// read, so the body is never read twice.
	obj := json.NewDecoder(bytes.NewReader(raw))
	obj.DisallowUnknownFields()
	if err := obj.Decode(dst); err != nil {
		return decodeV1Problem(nameTypeErrorField(err, raw, dst))
	}

	// A second Decode on the *body* must hit io.EOF; anything else means the
	// caller sent more than one JSON value and half of it would be ignored.
	// Checked last so that a malformed first object is reported as the field
	// error it is rather than as a multi-value body.
	//
	// Decode, not More(). More() reports whether another value is *in the
	// current array or object*, and it answers false on any read error —
	// including the MaxBytesError raised when the reader hits maxV1Body while
	// looking ahead. A body whose first object is valid, followed by padding
	// past the limit and a second value, therefore sailed through: More()
	// swallowed the size error, decodeV1 returned nil, and the trailing value
	// was silently dropped from a request the caller was told had succeeded
	// (#411). Decoding into a discard target surfaces both faults instead.
	var trailing json.RawMessage
	err := dec.Decode(&trailing)
	switch {
	case errors.Is(err, io.EOF):
		// Exactly one value, which is the contract. The decode cannot see an
		// explicit null on a plain-pointer field (it reads as absent), so that
		// is checked on the raw bytes last.
		return rejectExplicitNulls(raw, reflect.TypeOf(dst), "")

	case isMaxBytes(err):
		// The only fault that gets its own answer. "Your request is too big"
		// and "send exactly one object" are different instructions, and a
		// caller who padded past 1 MB cannot act on the second one.
		return decodeV1Problem(err)

	default:
		// Anything else past the first object — a second value, or trailing
		// garbage that does not parse — is the same mistake from the caller's
		// side: the body is not one JSON object. Kept as one message because
		// naming the structural rule is more actionable than reporting a
		// syntax error in bytes the server was never going to use.
		return apierr.BadRequest("The request body must contain exactly one JSON object.")
	}
}

// nameTypeErrorField puts the JSON field name back onto an UnmarshalTypeError
// that lost it, and returns every other error untouched.
//
// Go 1.27 stopped applying encoding/json's addErrorContext to errors coming out
// of a custom json.Unmarshaler. A plain struct field still arrives here as
// `Field: "protein_g"`; the identical mistake in an Optional[T] field arrives as
// `Field: ""`, because Optional.UnmarshalJSON delegates to a fresh
// json.Unmarshal that has no idea which key it is decoding. Under Go 1.26 both
// spellings were named, and the difference is invisible to the compiler and to
// any test that does not assert on the field name — which is what makes it worth
// a helper rather than a note. Left alone, every wrong-typed field on a PATCH
// body degrades from `422` plus `invalid_params: [{protein_g, expected int}]` to
// a bare `400 The request body must be a JSON object.` — the wrong status, and a
// message that describes a fault the caller did not make.
//
// Recovery is by replay: walk the object in body order and re-decode each
// `{key: value}` on its own against a fresh dst, and the first key that
// reproduces a type error is the one encoding/json stopped at. Body order is the
// load-bearing part — a map[string]json.RawMessage would name an arbitrary one
// of several bad fields — so the keys come off a token stream rather than a map.
//
// This runs only on the error path, after a request has already failed, so the
// second parse costs nothing a caller will notice. Probing decodes deliberately
// do NOT set DisallowUnknownFields: an unknown key is reported by the real
// decode above with its own message, and rejecting one here would misattribute
// the type error to whichever unknown key happened to come first.
func nameTypeErrorField(err error, raw json.RawMessage, dst any) error {
	var typeErr *json.UnmarshalTypeError
	if !errors.As(err, &typeErr) || typeErr.Field != "" {
		return err
	}
	// dst is always a non-nil pointer to a struct in decodeV1's callers; a
	// probe target cannot be built from anything else, so leave err as-is.
	rv := reflect.ValueOf(dst)
	if rv.Kind() != reflect.Pointer || rv.IsNil() || rv.Elem().Kind() != reflect.Struct {
		return err
	}

	dec := json.NewDecoder(bytes.NewReader(raw))
	if tok, tokErr := dec.Token(); tokErr != nil || tok != json.Delim('{') {
		return err
	}
	for dec.More() {
		keyTok, keyErr := dec.Token()
		if keyErr != nil {
			return err
		}
		key, ok := keyTok.(string)
		if !ok {
			return err
		}
		var value json.RawMessage
		if valErr := dec.Decode(&value); valErr != nil {
			return err
		}
		one, mErr := json.Marshal(map[string]json.RawMessage{key: value})
		if mErr != nil {
			return err
		}
		probe := reflect.New(rv.Elem().Type()).Interface()
		var probeErr *json.UnmarshalTypeError
		if errors.As(json.Unmarshal(one, probe), &probeErr) {
			// Copy rather than mutate: the caller's error is not ours to edit,
			// and only the name was ever missing.
			named := *typeErr
			named.Field = key
			// The bad value may sit inside a nested object of Optional
			// leaves (`goals.protein`). Name the leaf, not the parent, the
			// way a plain nested field (`features.todos`) is named.
			if ft, ok := jsonFieldType(rv.Elem().Type(), key); ok && len(value) > 0 && value[0] == '{' {
				var inner *json.UnmarshalTypeError
				if errors.As(nameTypeErrorField(typeErr, value, reflect.New(ft).Interface()), &inner) && inner.Field != "" {
					named.Field = key + "." + inner.Field
				}
			}
			return &named
		}
	}
	return err
}

// decodeV1Optional is decodeV1 for an endpoint whose request body the spec
// marks optional: an empty body (no bytes, or only whitespace) leaves dst at
// its zero value instead of failing as "not valid JSON". Any non-empty body is
// held to every rule decodeV1 enforces.
func decodeV1Optional(w http.ResponseWriter, r *http.Request, dst any) *apierr.Problem {
	if r.Body == nil {
		return nil
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxV1Body))
	if err != nil {
		return decodeV1Problem(err)
	}
	if len(bytes.TrimSpace(body)) == 0 {
		return nil
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	return decodeV1(w, r, dst)
}

// rejectExplicitNulls refuses `null` on a body field tagged `v1:"nonnull"`.
//
// A plain pointer field cannot tell `{"timezone": null}` from `{}`:
// encoding/json leaves the pointer nil either way. For a field the spec types
// as non-nullable that made an explicit null a silent no-op — the request
// answered 200 and the caller believed something was cleared or switched off
// (`features.notes: null` left notes on). Nullable PATCH fields use Optional
// (invariant 7); a field that may be absent but never null carries the tag,
// and a null for it is a 422 naming the field.
//
// Nested objects are walked so a tagged leaf inside, say, `features` is named
// `features.notes`. Runs only on bodies that already decoded cleanly, so the
// raw bytes are known to be one valid JSON object.
func rejectExplicitNulls(raw json.RawMessage, t reflect.Type, prefix string) *apierr.Problem {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if t.Kind() != reflect.Struct {
		return nil
	}
	var obj map[string]json.RawMessage
	if json.Unmarshal(raw, &obj) != nil {
		return nil
	}
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		if name == "" || name == "-" {
			continue
		}
		val, ok := obj[name]
		if !ok {
			continue
		}
		if string(bytes.TrimSpace(val)) == "null" {
			if f.Tag.Get("v1") == "nonnull" {
				return apierr.Unprocessable("A field that cannot be null was null.",
					apierr.InvalidParam{Name: prefix + name, Reason: "must not be null; omit the key to leave it unchanged"})
			}
			continue
		}
		if len(val) > 0 && val[0] == '{' {
			if p := rejectExplicitNulls(val, f.Type, prefix+name+"."); p != nil {
				return p
			}
		}
	}
	return nil
}

// jsonFieldType returns the struct type behind the field of t whose JSON name
// is key, with pointers removed; ok is false when there is none or it is not a
// struct.
func jsonFieldType(t reflect.Type, key string) (reflect.Type, bool) {
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		if name, _, _ := strings.Cut(f.Tag.Get("json"), ","); name != key {
			continue
		}
		ft := f.Type
		for ft.Kind() == reflect.Pointer {
			ft = ft.Elem()
		}
		return ft, ft.Kind() == reflect.Struct
	}
	return nil, false
}

// isMaxBytes reports whether err is the size-limit failure raised by
// http.MaxBytesReader. Split out because decodeV1 has to distinguish it from
// every other trailing-read failure, while decodeV1Problem only has to map it.
func isMaxBytes(err error) bool {
	var maxErr *http.MaxBytesError
	return errors.As(err, &maxErr)
}

// decodeV1Problem maps an encoding/json failure onto a problem detail. Shared
// by both decodeV1 passes: the size and syntax errors can only come from the
// first, the field-level ones only from the second, and keeping one mapping
// means the two passes cannot drift into reporting the same fault differently.
func decodeV1Problem(err error) *apierr.Problem {
	var maxErr *http.MaxBytesError
	if errors.As(err, &maxErr) {
		return apierr.New(http.StatusRequestEntityTooLarge, "body-too-large",
			"Request body too large",
			fmt.Sprintf("The request body exceeds the %d byte limit.", maxV1Body))
	}
	var typeErr *json.UnmarshalTypeError
	if errors.As(err, &typeErr) {
		// Field is empty when the mismatch is the body itself rather than one
		// of its fields. decodeV1's own shape check now catches that case
		// first, so this branch is a backstop for a dst that is not a struct;
		// it stays because typeErr.Type is the destination *Go* type, and
		// answering `{"name": "", "reason": "expected handler.v1EntryInput"}`
		// is both useless to the caller and a leak of an internal type name
		// into a public response.
		if typeErr.Field == "" {
			return apierr.BadRequest("The request body must be a JSON object.")
		}
		return apierr.Unprocessable("A field has the wrong type.",
			apierr.InvalidParam{
				Name:   typeErr.Field,
				Reason: fmt.Sprintf("expected %s", typeErr.Type.String()),
			})
	}
	// json's unknown-field error is only available as a string; converting it
	// here is what lets the caller see WHICH field they misspelled.
	if field, ok := strings.CutPrefix(err.Error(), "json: unknown field "); ok {
		return apierr.BadRequest("Unknown field " + field + ".")
	}
	return apierr.BadRequest("The request body is not valid JSON.")
}

// pathDate reads and validates a YYYY-MM-DD path parameter.
func pathDate(r *http.Request) (string, *apierr.Problem) {
	d := chi.URLParam(r, "date")
	if !isValidDate(d) {
		return "", apierr.BadRequest("The date must be in YYYY-MM-DD format.")
	}
	return d, nil
}

// pathID reads and validates a positive integer path parameter.
func pathID(r *http.Request) (int, *apierr.Problem) {
	id, ok := model.ParseID(chi.URLParam(r, "id"))
	if !ok {
		return 0, apierr.BadRequest("The id must be a positive integer.")
	}
	return id, nil
}

// queryDate reads an optional YYYY-MM-DD query parameter. A missing parameter
// yields ("", nil); a present-but-malformed one is an error rather than being
// silently ignored.
func queryDate(r *http.Request, name string) (string, *apierr.Problem) {
	v := strings.TrimSpace(r.URL.Query().Get(name))
	if v == "" {
		return "", nil
	}
	if !isValidDate(v) {
		return "", apierr.BadRequest(fmt.Sprintf("%q must be in YYYY-MM-DD format.", name))
	}
	return v, nil
}

const (
	defaultPageSize = 50
	maxPageSize     = 200
)

// queryLimit reads the page size, clamped to maxPageSize.
func queryLimit(r *http.Request) (int, *apierr.Problem) {
	v := strings.TrimSpace(r.URL.Query().Get("limit"))
	if v == "" {
		return defaultPageSize, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n <= 0 {
		return 0, apierr.BadRequest(`"limit" must be a positive integer.`)
	}
	if n > maxPageSize {
		n = maxPageSize
	}
	return n, nil
}

// --- Keyset pagination ----------------------------------------------------
//
// Entries paginate by keyset, not by OFFSET. Entries are ordered newest-first
// and new ones are inserted constantly, so an OFFSET-based page 2 would skip
// or repeat rows whenever a row is added between requests. A cursor pinned to
// the last row of the previous page cannot slip like that.

// cursor is the opaque position token: the (date, id) of the last row of the
// previous page. It is base64 solely to discourage clients from parsing and
// depending on the format.
type cursor struct {
	Date string
	ID   int
}

func encodeCursor(c cursor) string {
	return base64.RawURLEncoding.EncodeToString([]byte(c.Date + "," + strconv.Itoa(c.ID)))
}

func decodeCursor(s string) (cursor, error) {
	raw, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return cursor{}, errors.New("malformed cursor")
	}
	date, idStr, ok := strings.Cut(string(raw), ",")
	if !ok || !isValidDate(date) {
		return cursor{}, errors.New("malformed cursor")
	}
	id, ok := model.ParseID(idStr)
	if !ok {
		return cursor{}, errors.New("malformed cursor")
	}
	return cursor{Date: date, ID: id}, nil
}

// queryCursor reads the optional pagination cursor.
func queryCursor(r *http.Request) (*cursor, *apierr.Problem) {
	v := strings.TrimSpace(r.URL.Query().Get("cursor"))
	if v == "" {
		return nil, nil
	}
	c, err := decodeCursor(v)
	if err != nil {
		return nil, apierr.BadRequest("The cursor is malformed. Use the next_cursor value from a previous response verbatim.")
	}
	return &c, nil
}

// --- Shared context helpers ----------------------------------------------

// v1User returns the authenticated user. RequireAPIToken guarantees one is
// present on every routed v1 request.
func v1User(r *http.Request) *model.User { return middleware.GetCurrentUser(r) }

// v1Today returns today's date in the user's timezone. A script that POSTs an
// entry with no date means "now, where I am", and the user's stored timezone is
// the only defensible interpretation — a token has no browser to ask.
func v1Today(r *http.Request) string {
	user := v1User(r)
	tz := user.GetTimezone()
	if tz == "" {
		tz = "UTC"
	}
	return service.FormatDateInTz(time.Now(), tz)
}

// v1Tz returns the timezone used to render timestamps for this user.
func v1Tz(r *http.Request) string {
	tz := v1User(r).GetTimezone()
	if tz == "" {
		tz = "UTC"
	}
	return tz
}

// dbFail logs the real error and returns the generic problem sent to clients.
// Every 500 on the v1 surface goes through here so no internal detail — table
// names, constraint names, driver messages — can reach a caller.
func dbFail(op string, err error) *apierr.Problem {
	slog.Error("v1 database operation failed", "op", op, "error", err)
	return apierr.Internal("The request could not be completed.")
}
