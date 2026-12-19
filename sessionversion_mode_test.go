package s7commplus

import "testing"

// The device strings s7commplus decide_legitimation_mode is tested with, and the S7-1200 G2,
// SIPLUS RAIL and SINUMERIK ONE numbers of TIA Portal V21.1's catalog.
func TestDecideLegitimationMode(t *testing.T) {
	cases := []struct {
		device string
		mode   LegitimationMode
	}{
		{"1;6ES7 512-1DK01-0AB0 ;V2.9", LegitimationLegacy},
		{"1;6ES7 512-1DK01-0AB0 ;V3.1", LegitimationNew},
		{"1;6ES7 215-1AG40-0XB0 ;V4.2", LegitimationNone},
		{"1;6ES7 215-1AG40-0XB0 ;V4.3", LegitimationLegacy},
		{"1;6ES7 215-1AG40-0XB0 ;V4.7", LegitimationNew},
		{"1;6ES7 212-1AE50-0XB0 ;V1.0", LegitimationNew},
		{"1;6ES7 216-1AL51-0XB0;V4.2", LegitimationNew},
		{"1;6ES7 217-1AM51-0XB0 ;V4.2", LegitimationNew},
		{"1;6AG1 214-1AH50-7XB0;V4.2", LegitimationNew},
		{"1;6AG1 214-1AF50-2XB0;V4.2", LegitimationNew},
		{"1;6AG2 214-1HH50-4XB0;V4.1", LegitimationNew},
		{"1; 6ag1 214-1ah50-7xb0;V4.2", LegitimationNew},
		{"1;6AG2 212-1AE40-1XB0;V4.2", LegitimationNone},
		{"1;6AG2 214-1AG40-1XB0;V4.7", LegitimationNew},
		{"1;6AG2 516-3FP03-4AB0;V3.0", LegitimationLegacy},
		{"1;6AG2 516-3FP03-4AB0;V4.2", LegitimationNew},
		{"1;6AG1 214-1AG40-2XB0;V4.2", LegitimationNone},
		{"1;60S7 212-1AE50-0XB0 ;V1.0", LegitimationNone},
		{"1;6FC5 518-4FP00-5AB1;V3.1", LegitimationNew},
		{"1;6FC5 317-4AA01-0AB0;V2.9", LegitimationLegacy},
		{"1;6FC5 371-0AA30-0AA0;V3.1", LegitimationNone},
		{"1;6ES7 672-7FC01-0YA0;V21.9", LegitimationLegacy},
		{"1;6ES7 SIM-01500-APLC;S4.1", LegitimationNew},
	}
	for _, c := range cases {
		if got := DecideLegitimationMode(c.device); got != c.mode {
			t.Errorf("DecideLegitimationMode(%q) = %v, want %v", c.device, got, c.mode)
		}
	}
}
