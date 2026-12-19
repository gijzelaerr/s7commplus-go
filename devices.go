package s7commplus

import (
	"regexp"
	"strings"
	"unicode"
)

// DeviceInfo is what a PLC's ServerSessionVersion says about it.
type DeviceInfo struct {
	// DeviceString is the PAOM string as sent, e.g. "1;6ES7 512-1SK01-0AB0;V1.8".
	DeviceString string
	OrderNumber  string // e.g. "6ES7 512-1SK01-0AB0"
	Firmware     string // as sent, e.g. "V1.8"
	// Name is the module name from s7commplus's device table, "" when unknown.
	Name string
	// Family is DeviceFamily of the order number, "" when unknown.
	Family string
}

// ParseDeviceString splits a PAOM device string, "<series>;<order number>;<firmware>"
// with optional padding around the fields, as s7commplus parse_device_string does;
// false when it has fewer than three fields or no order number.
func ParseDeviceString(s string) (DeviceInfo, bool) {
	fields := strings.Split(s, ";")
	for i := range fields {
		fields[i] = strings.TrimFunc(fields[i], isPythonSpace)
	}
	if len(fields) < 3 || fields[1] == "" {
		return DeviceInfo{}, false
	}
	order := fields[1]
	return DeviceInfo{s, order, fields[len(fields)-1], DeviceName(order), DeviceFamily(order)}, true
}

// DeviceName is the module name of an order number, "" when unknown. The middle field
// of a whole PAOM string resolves like the bare order number.
func DeviceName(orderNumber string) string {
	key := strings.TrimSpace(orderNumber)
	if strings.Contains(key, ";") {
		if fields := strings.Split(key, ";"); len(fields) >= 2 {
			key = strings.TrimSpace(fields[1])
		}
	}
	return deviceNames[key]
}

// isPythonSpace is Python's str.isspace, whose str.strip s7commplus applies: it also
// strips the separators U+001C to U+001F, which unicode.IsSpace does not.
func isPythonSpace(r rune) bool {
	return unicode.IsSpace(r) || (0x1c <= r && r <= 0x1f)
}

var softwareOrSP = regexp.MustCompile(`\b1\d{3}SP|\b15\d\dS\b`)

// DeviceFamily classifies an order number: "s7-1200", "s7-1500", "s7-1500-sp" (the SP
// and software controllers), "plcsim" or "et200"; "" when the order number is unknown
// or not a controller.
func DeviceFamily(orderNumber string) string {
	name := DeviceName(orderNumber)
	if name == "" {
		return ""
	}
	upper := strings.ToUpper(name)
	switch {
	case strings.Contains(upper, "ET200"):
		return "et200"
	case strings.Contains(upper, "SIM"):
		return "plcsim"
	case softwareOrSP.MatchString(upper):
		return "s7-1500-sp"
	case strings.Contains(upper, "CPU 15"):
		return "s7-1500"
	case strings.Contains(upper, "CPU 12"):
		return "s7-1200"
	}
	return ""
}

// DeviceInfo is what the PLC's ServerSessionVersion says about it; false when it sent
// no device string. No request is made.
func (c *Client) DeviceInfo() (DeviceInfo, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	text, ok := SessionVersionString(c.s.serverSessionVersion)
	if !ok {
		return DeviceInfo{}, false
	}
	return ParseDeviceString(text)
}
