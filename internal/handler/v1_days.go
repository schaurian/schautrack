package handler

import (
	"net/http"

	"schautrack/internal/apierr"
	"schautrack/internal/service"
)

// Parity contract stub (B1). B2 replaces the body; until then the route
// exists, is scoped and documented, and answers 501 not-implemented.

// DaysV1 handles GET /api/v1/days.
//
// ?user= is authorized first, even in the stub: the spec documents it, and
// TestV1SpecDocumentsUserParamExactlyWhereItWorks holds every endpoint that
// documents it to resolving it before anything else — so a ?user= without
// links:read is a 403, and a malformed one a 400, before any date validation.
func (h *V1Handler) DaysV1(w http.ResponseWriter, r *http.Request) {
	if _, prob := h.resolveTarget(r, service.ShareNutrition); prob != nil {
		apierr.Write(w, r, prob)
		return
	}
	apierr.Write(w, r, apierr.New(http.StatusNotImplemented, "not-implemented", "Not implemented",
		"This server does not implement GET /api/v1/days yet."))
}
