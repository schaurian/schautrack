package handler

import (
	"net/http"

	"schautrack/internal/apierr"
)

// Parity contract stubs (B1). B3 replaces each body; until then the route
// exists, is scoped and documented, and answers 501 not-implemented.

// CreateLinkRequestV1 handles POST /api/v1/link-requests.
func (h *V1Handler) CreateLinkRequestV1(w http.ResponseWriter, r *http.Request) {
	apierr.Write(w, r, apierr.New(http.StatusNotImplemented, "not-implemented", "Not implemented",
		"This server does not implement POST /api/v1/link-requests yet."))
}

// AcceptLinkRequestV1 handles POST /api/v1/link-requests/{id}/accept.
func (h *V1Handler) AcceptLinkRequestV1(w http.ResponseWriter, r *http.Request) {
	apierr.Write(w, r, apierr.New(http.StatusNotImplemented, "not-implemented", "Not implemented",
		"This server does not implement POST /api/v1/link-requests/{id}/accept yet."))
}

// DeleteLinkRequestV1 handles DELETE /api/v1/link-requests/{id}.
func (h *V1Handler) DeleteLinkRequestV1(w http.ResponseWriter, r *http.Request) {
	apierr.Write(w, r, apierr.New(http.StatusNotImplemented, "not-implemented", "Not implemented",
		"This server does not implement DELETE /api/v1/link-requests/{id} yet."))
}

// UpdateLinkV1 handles PATCH /api/v1/links/{user_id}.
func (h *V1Handler) UpdateLinkV1(w http.ResponseWriter, r *http.Request) {
	apierr.Write(w, r, apierr.New(http.StatusNotImplemented, "not-implemented", "Not implemented",
		"This server does not implement PATCH /api/v1/links/{user_id} yet."))
}

// DeleteLinkV1 handles DELETE /api/v1/links/{user_id}.
func (h *V1Handler) DeleteLinkV1(w http.ResponseWriter, r *http.Request) {
	apierr.Write(w, r, apierr.New(http.StatusNotImplemented, "not-implemented", "Not implemented",
		"This server does not implement DELETE /api/v1/links/{user_id} yet."))
}
