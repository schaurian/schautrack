package to.schauer.schautrack.data.api

import to.schauer.schautrack.data.ApiJson
import to.schauer.schautrack.data.http.V1Http
import to.schauer.schautrack.data.model.AppliedBudget
import to.schauer.schautrack.data.model.Plan
import to.schauer.schautrack.data.model.PlanGoalInput
import to.schauer.schautrack.data.model.PlanMetrics
import to.schauer.schautrack.data.model.encodeBody

class PlanClient(private val http: V1Http) : PlanApi {
    override suspend fun plan(): Plan = ApiJson.decodeFromString(http.get(http.url("plan")))

    // PUT replaces all four metrics; a null one is cleared, so nulls are sent explicitly.
    override suspend fun putMetrics(m: PlanMetrics): Plan =
        ApiJson.decodeFromString(http.send("PUT", http.url("plan/metrics"), encodeBody(m)))

    // The spec answers 200 with the recomputed plan; the body is not needed (refetch), so 204 works too.
    override suspend fun clearMetrics() {
        http.send("DELETE", http.url("plan/metrics"), null)
    }

    /** The target is sent in the account's own unit, exactly as entered: the server stores it unconverted. */
    override suspend fun putGoal(g: PlanGoalInput): Plan =
        ApiJson.decodeFromString(http.send("PUT", http.url("plan/goal"), encodeBody(g)))

    override suspend fun abandonGoal() {
        http.send("DELETE", http.url("plan/goal"), null)
    }

    override suspend fun applyBudget(idempotencyKey: String): AppliedBudget =
        ApiJson.decodeFromString(http.send("POST", http.url("plan/goal/apply-budget"), null, idempotencyKey))
}
