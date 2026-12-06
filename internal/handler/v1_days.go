package handler

import (
	"net/http"

	"schautrack/internal/apierr"
)

// Parity contract stubs (B1). B2 replaces each body; until then the route
// exists, is scoped and documented, and answers 501 not-implemented.

// DaysV1 handles GET /api/v1/days.
func (h *V1Handler) DaysV1(w http.ResponseWriter, r *http.Request) {
	apierr.Write(w, r, apierr.New(http.StatusNotImplemented, "not-implemented", "Not implemented",
		"This server does not implement GET /api/v1/days yet."))
}
