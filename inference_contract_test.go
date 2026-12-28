package prism

import (
	"math"
	"testing"
)

func TestInferenceContract(t *testing.T) {
	model := DefaultInferenceModel()
	input := [4]float64{0.1, 0.6, 0.2, 0.1}

	for _, k := range []int{1, 3, 7} {
		_, confidence := model.Predict(input, k)
		want := 0.6 * math.Exp(-float64(k)/7.0)
		if math.IsNaN(confidence) || math.Abs(confidence-want) > 1e-10 {
			t.Fatalf("Predict(k=%d) confidence = %v, want %v", k, confidence, want)
		}
	}

	for i := 0; i < 4; i++ {
		invalid := input
		invalid[i] = math.NaN()
		if _, confidence := model.Predict(invalid, 1); confidence != 0 {
			t.Fatalf("Predict with NaN at index %d confidence = %v, want 0", i, confidence)
		}
	}

	trendCases := []struct {
		name    string
		current [4]float64
		future  [4]float64
		want    string
	}{
		{"collapsing", [4]float64{0.6, 0.2, 0.1, 0.1}, [4]float64{0.4, 0.2, 0.25, 0.15}, "collapsing"},
		{"degrading", [4]float64{0.6, 0.2, 0.1, 0.1}, [4]float64{0.4, 0.4, 0.1, 0.1}, "degrading"},
		{"improving", [4]float64{0.6, 0.2, 0.1, 0.1}, [4]float64{0.75, 0.05, 0.1, 0.1}, "improving"},
		{"stable", [4]float64{0.6, 0.2, 0.1, 0.1}, [4]float64{0.68, 0.12, 0.1, 0.1}, "stable"},
		{"steady stable", [4]float64{0.3, 0.3, 0.2, 0.2}, [4]float64{0.4, 0.2, 0.2, 0.2}, "stable"},
		{"degrading index 1+2", [4]float64{0.6, 0.1, 0.1, 0.2}, [4]float64{0.5, 0.2, 0.2, 0.1}, "degrading"},
	}
	for _, tc := range trendCases {
		if got := determineTrend(tc.current, tc.future); got != tc.want {
			t.Errorf("%s: determineTrend = %q, want %q", tc.name, got, tc.want)
		}
	}
}
