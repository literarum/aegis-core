package aegis

import (
	"testing"
	"time"
)

// The original test used a shared fixture from the private package.
var start = time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC)

func TestSLOEmptyWindowIsUnknown(t *testing.T) {
	report, err := SummarizeSLO(start, start.Add(time.Hour), nil)
	if err != nil || report.AccessUnknown != time.Hour || report.InfrastructureUnknown != time.Hour ||
		report.RouteUnknown != time.Hour || report.AccessLowerBound() != 0 {
		t.Fatalf("unknown window was incorrectly classified: %+v, %v", report, err)
	}
}

func TestSLORejectsContradictoryEvidence(t *testing.T) {
	end := start.Add(time.Hour)
	for _, row := range []Interval{
		{start, end, Available, Unavailable, Unobserved},
		{start.Add(-time.Minute), end, Available, Available, Unobserved},
		{start, end, Observation(99), Available, Unobserved},
	} {
		report, err := SummarizeSLO(start, end, []Interval{row})
		if err == nil || report != (SLOReport{}) {
			t.Fatalf("accepted contradictory or invalid input: %+v, %v", report, err)
		}
	}
}
