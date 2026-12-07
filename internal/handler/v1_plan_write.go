package handler

import (
	"net/http"

	"schautrack/internal/apierr"
)

// Parity contract stubs (B1). B3 replaces each body; until then the route
// exists, is scoped and documented, and answers 501 not-implemented.

// PutPlanMetricsV1 handles PUT /api/v1/plan/metrics.
func (h *V1Handler) PutPlanMetricsV1(w http.ResponseWriter, r *http.Request) {
	apierr.Write(w, r, apierr.New(http.StatusNotImplemented, "not-implemented", "Not implemented",
		"This server does not implement PUT /api/v1/plan/metrics yet."))
}

// DeletePlanMetricsV1 handles DELETE /api/v1/plan/metrics.
func (h *V1Handler) DeletePlanMetricsV1(w http.ResponseWriter, r *http.Request) {
	apierr.Write(w, r, apierr.New(http.StatusNotImplemented, "not-implemented", "Not implemented",
		"This server does not implement DELETE /api/v1/plan/metrics yet."))
}

// PutPlanGoalV1 handles PUT /api/v1/plan/goal.
func (h *V1Handler) PutPlanGoalV1(w http.ResponseWriter, r *http.Request) {
	apierr.Write(w, r, apierr.New(http.StatusNotImplemented, "not-implemented", "Not implemented",
		"This server does not implement PUT /api/v1/plan/goal yet."))
}

// DeletePlanGoalV1 handles DELETE /api/v1/plan/goal.
func (h *V1Handler) DeletePlanGoalV1(w http.ResponseWriter, r *http.Request) {
	apierr.Write(w, r, apierr.New(http.StatusNotImplemented, "not-implemented", "Not implemented",
		"This server does not implement DELETE /api/v1/plan/goal yet."))
}

// ApplyPlanBudgetV1 handles POST /api/v1/plan/goal/apply-budget.
func (h *V1Handler) ApplyPlanBudgetV1(w http.ResponseWriter, r *http.Request) {
	apierr.Write(w, r, apierr.New(http.StatusNotImplemented, "not-implemented", "Not implemented",
		"This server does not implement POST /api/v1/plan/goal/apply-budget yet."))
}
