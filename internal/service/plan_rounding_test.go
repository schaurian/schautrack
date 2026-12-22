package service

import (
	"encoding/json"
	"math"
	"testing"
	"time"

	"schautrack/internal/model"
)

func roundingInputs(curKg float64, goal *model.WeightGoal) PlanInputs {
	h, by, sex, act := 180.0, 1990, "male", "moderate"
	return PlanInputs{
		CurrentWeight: &curKg, HeightCm: &h, BirthYear: &by, Sex: &sex, ActivityLevel: &act,
		Goal: goal, Now: time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC),
	}
}

// DATA-28: pound accounts had the plan's weights rounded twice — to 0.1 kg in
// AssemblePlan, then to 0.1 lb after converting — so the curve started off the
// current weight (150 lb -> 149.9 lb).
func TestLbPlanCurveStartsAtCurrentWeight(t *testing.T) {
	bad := 0
	for tenths := 1500; tenths <= 3000; tenths++ {
		lb := float64(tenths) / 10
		kg := ToKg(lb, "lb")
		rate := 0.5
		resp := AssemblePlan(roundingInputs(kg, &model.WeightGoal{StartWeight: kg, StartDate: "2026-12-01",
			TargetWeight: kg - 10, PaceMode: "rate", RateKgPerWeek: &rate}))
		ConvertPlanResponseToDisplayUnit(&resp, "lb")
		if resp.Computed.PlanCurve[0].Weight != *resp.CurrentWeight {
			if bad < 3 {
				t.Errorf("currentWeight=%v lb, planCurve[0]=%v lb", *resp.CurrentWeight, resp.Computed.PlanCurve[0].Weight)
			}
			bad++
		}
	}
	if bad > 0 {
		t.Errorf("%d of 1501 pound weights: the plan curve starts off the current weight", bad)
	}
}

// The kg payload still carries one-decimal weights after the rounding moved
// into ConvertPlanResponseToDisplayUnit.
func TestKgPlanWeightsStayRounded(t *testing.T) {
	rate := 0.5
	resp := AssemblePlan(roundingInputs(83.37, &model.WeightGoal{StartWeight: 83.37, StartDate: "2026-12-01",
		TargetWeight: 73.37, PaceMode: "rate", RateKgPerWeek: &rate}))
	ConvertPlanResponseToDisplayUnit(&resp, "kg")
	for i, p := range resp.Computed.PlanCurve {
		if p.Weight != round1(p.Weight) {
			t.Fatalf("planCurve[%d] = %v, not rounded to 0.1", i, p.Weight)
		}
	}
	if hr := resp.HealthyRange; hr.Min != round1(hr.Min) || hr.Max != round1(hr.Max) {
		t.Errorf("healthyRange %+v not rounded to 0.1", *hr)
	}
}

// DATA-27: a date-mode goal whose target is the start weight derives rate 0,
// and the <=0 gate left it without a budget. It gets the TDEE, as a
// rate-mode maintain goal does, and the payload still encodes.
func TestDateModeMaintainGoalHasBudget(t *testing.T) {
	date := "2027-06-01"
	resp := AssemblePlan(roundingInputs(80, &model.WeightGoal{StartWeight: 80, StartDate: "2026-12-01",
		TargetWeight: 80, PaceMode: "date", TargetDate: &date}))
	if resp.Computed == nil {
		t.Fatal("date-mode maintain goal: no computed budget")
	}
	if want := int(math.Round(resp.Computed.TDEE)); resp.Computed.BudgetKcal != want {
		t.Errorf("budget %d, want the TDEE %v", resp.Computed.BudgetKcal, resp.Computed.TDEE)
	}
	if _, err := json.Marshal(resp); err != nil {
		t.Errorf("payload does not encode: %v", err)
	}
}

// AssemblePlan itself leaves every weight unrounded (the curve past week 0,
// the healthy range, lean and fat mass), so no lb value is rounded in kg
// first.
func TestAssemblePlanLeavesWeightsUnrounded(t *testing.T) {
	rate := 0.5
	in := roundingInputs(83.37, &model.WeightGoal{StartWeight: 83.37, StartDate: "2026-12-01",
		TargetWeight: 73.37, PaceMode: "rate", RateKgPerWeek: &rate})
	in.CurrentBodyFat = &BodyFatReading{Date: "2026-12-20", WeightKg: 83.37, Pct: 24.5}
	resp := AssemblePlan(in)
	unrounded := func(v float64) bool { return v != round1(v) }
	if len(resp.Computed.PlanCurve) < 2 || !unrounded(resp.Computed.PlanCurve[1].Weight) {
		t.Errorf("planCurve[1] = %v, want full precision", resp.Computed.PlanCurve[1].Weight)
	}
	if !unrounded(resp.HealthyRange.Min) {
		t.Errorf("healthyRange.min = %v, want full precision", resp.HealthyRange.Min)
	}
	if resp.Composition == nil || !unrounded(resp.Composition.LeanMass) || !unrounded(resp.Composition.FatMass) {
		t.Errorf("composition = %+v, want full precision", resp.Composition)
	}
}
