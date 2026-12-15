package s7commplus

import "testing"

func TestDeviceFamilies(t *testing.T) {
	// The families s7commplus device_family gives these order numbers.
	for order, family := range map[string]string{
		"6ES7 215-1AG40-0XB0": "s7-1200", "6ES7 512-1SM03-0AB0": "s7-1500-sp", "6ES7 672-5AC00-0YA0": "s7-1500-sp",
		"6ES7 677-2AA30-0AA0": "s7-1500-sp", "6ES7 SIM-01200-VPLC": "plcsim", "6ES7 SIM-ET200-VPLC": "et200",
		"6ES7 841-0CC05-0YA5": "plcsim", "6AG1 511-1AK00-2AB0": "s7-1500", "9999": "",
	} {
		if got := DeviceFamily(order); got != family {
			t.Errorf("%s: family %q, want %q", order, got, family)
		}
	}
	info, ok := ParseDeviceString("1;6ES7 215-1AG40-0XB0 ;V4.2")
	if !ok || info.OrderNumber != "6ES7 215-1AG40-0XB0" || info.Firmware != "V4.2" || info.Name != "CPU 1215C DC/DC/DC" ||
		info.Family != "s7-1200" {
		t.Errorf("parsed %+v", info)
	}
	if _, ok := ParseDeviceString("1;;V4.2"); ok {
		t.Error("a device string without an order number parses")
	}
	if info, ok := ParseDeviceString("1;X;Y;V4"); !ok || info.OrderNumber != "X" || info.Firmware != "V4" || info.Name != "" {
		t.Errorf("four fields parse as %+v", info)
	}
}
