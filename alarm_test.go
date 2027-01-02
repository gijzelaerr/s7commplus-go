package s7commplus

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"strconv"
	"testing"
)

// alarmVectors is testdata/alarms.json, written by integration/alarm_vectors.py from the
// Python s7commplus client.
type alarmVectors struct {
	Requests []struct {
		Name        string   `json:"name"`
		Hex         string   `json:"hex"`
		Languages   []uint32 `json:"languages"`
		Domains     []uint16 `json:"domains"`
		CreditLimit int      `json:"credit_limit"`
		Full        bool     `json:"full"`
	} `json:"requests"`
	Decodes []struct {
		Name           string      `json:"name"`
		Kind           string      `json:"kind"`
		Hex            string      `json:"hex"`
		Languages      []uint32    `json:"languages"`
		SubscriptionID uint32      `json:"subscription_id"`
		CreditTick     byte        `json:"credit_tick"`
		SequenceNumber uint32      `json:"sequence_number"`
		ChangeCounter  byte        `json:"change_counter"`
		Timestamp      *uint64     `json:"timestamp"`
		Alarms         []alarmJSON `json:"alarms"`
	} `json:"decodes"`
}

type alarmJSON struct {
	CPUAlarmID           uint64   `json:"cpu_alarm_id"`
	AllStatesInfo        int64    `json:"all_states_info"`
	Domain               int64    `json:"domain"`
	MessageType          int64    `json:"message_type"`
	SequenceCounter      int64    `json:"sequence_counter"`
	Name                 string   `json:"name"`
	State                string   `json:"state"`
	Timestamp            *uint64  `json:"timestamp"`
	AcknowledgeTimestamp *uint64  `json:"acknowledge_timestamp"`
	HMIInfo              string   `json:"hmi_info"`
	AssociatedValues     []string `json:"associated_values"`
	Texts                map[string]struct {
		Info       string   `json:"info"`
		Alarm      string   `json:"alarm"`
		Additional []string `json:"additional"`
	} `json:"texts"`
}

func toAlarmJSON(a Alarm) alarmJSON {
	j := alarmJSON{
		CPUAlarmID: a.CPUAlarmID, AllStatesInfo: a.AllStatesInfo, Domain: a.Domain, MessageType: a.MessageType,
		SequenceCounter: a.SequenceCounter, Name: a.Name, State: a.State, Timestamp: a.Timestamp,
		AcknowledgeTimestamp: a.AcknowledgeTimestamp, HMIInfo: hex.EncodeToString(a.HMIInfo),
		AssociatedValues: []string{},
	}
	for _, v := range a.AssociatedValues {
		j.AssociatedValues = append(j.AssociatedValues, hex.EncodeToString(v))
	}
	j.Texts = map[string]struct {
		Info       string   `json:"info"`
		Alarm      string   `json:"alarm"`
		Additional []string `json:"additional"`
	}{}
	for language, t := range a.Texts {
		j.Texts[strconv.FormatUint(uint64(language), 10)] = struct {
			Info       string   `json:"info"`
			Alarm      string   `json:"alarm"`
			Additional []string `json:"additional"`
		}{t.InfoText, t.AlarmText, t.AdditionalTexts[:]}
	}
	return j
}

func loadAlarmVectors(t *testing.T) alarmVectors {
	t.Helper()
	data, err := os.ReadFile("testdata/alarms.json")
	if err != nil {
		t.Fatal(err)
	}
	var v alarmVectors
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestAlarmRequestsMatchPython(t *testing.T) {
	v := loadAlarmVectors(t)
	if len(v.Requests) < 4 {
		t.Fatalf("only %d alarm requests", len(v.Requests))
	}
	for _, tc := range v.Requests {
		var got []byte
		if tc.Name == "explore" {
			got = buildAlarmExplorePayload()
		} else {
			var err error
			got, err = buildAlarmSubscriptionPayload(0x70000123, tc.Languages, tc.Domains, tc.CreditLimit, tc.Full)
			if err != nil {
				t.Fatalf("%s: %v", tc.Name, err)
			}
		}
		if want := mustHex(t, tc.Hex); !bytes.Equal(got, want) {
			t.Errorf("%s: Go builds\n%x\nPython builds\n%x", tc.Name, got, want)
		}
	}
	if _, err := buildAlarmSubscriptionPayload(1, []uint32{1031}, nil, 10, false); err == nil {
		t.Error("an S7-1200 alarm subscription with languages is accepted")
	}
	if _, err := buildAlarmSubscriptionPayload(1, nil, nil, 256, true); err == nil {
		t.Error("credit limit 256 is accepted")
	}
}

func TestAlarmsDecodeAsPython(t *testing.T) {
	v := loadAlarmVectors(t)
	if len(v.Decodes) < 10 {
		t.Fatalf("only %d alarm decodes", len(v.Decodes))
	}
	for _, tc := range v.Decodes {
		var alarms []Alarm
		data := mustHex(t, tc.Hex)
		switch tc.Kind {
		case "explore":
			var err error
			if alarms, err = decodeAlarmExplore(data, tc.Languages, nil); err != nil {
				t.Fatalf("%s: %v", tc.Name, err)
			}
		case "notification":
			e, err := DecodeAlarmEvent(data, tc.Languages)
			if err != nil {
				t.Fatalf("%s: %v", tc.Name, err)
			}
			if e.SubscriptionID != tc.SubscriptionID || e.CreditTick != tc.CreditTick || e.SequenceNumber != tc.SequenceNumber ||
				e.ChangeCounter != tc.ChangeCounter || !reflect.DeepEqual(e.Timestamp, tc.Timestamp) {
				t.Errorf("%s: head %+v", tc.Name, e)
			}
			alarms = e.Alarms
		}
		got := []alarmJSON{}
		for _, a := range alarms {
			got = append(got, toAlarmJSON(a))
		}
		want := tc.Alarms
		if want == nil {
			want = []alarmJSON{}
		}
		if !reflect.DeepEqual(got, want) {
			g, _ := json.Marshal(got)
			w, _ := json.Marshal(want)
			t.Errorf("%s:\nGo     %s\nPython %s", tc.Name, g, w)
		}
	}
}

func TestAlarmExploreRefusal(t *testing.T) {
	_, err := decodeAlarmExplore(mustHex(t, "c08895b080e6a5fff4000000000e00000000"), nil, nil)
	var rv *ReturnValueError
	if !errors.As(err, &rv) {
		t.Fatalf("a refused alarm EXPLORE gives %v", err)
	}
}

// FuzzAlarms checks that alarm decoding never panics on malformed input.
func FuzzAlarms(f *testing.F) {
	data, err := os.ReadFile("testdata/alarms.json")
	if err != nil {
		f.Fatal(err)
	}
	var v alarmVectors
	if err := json.Unmarshal(data, &v); err != nil {
		f.Fatal(err)
	}
	for _, tc := range v.Decodes {
		b, _ := hex.DecodeString(tc.Hex)
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		_, _ = decodeAlarmExplore(b, nil, nil)
		_, _ = DecodeAlarmEvent(b, []uint32{1033})
		_ = notificationSubscription(b)
	})
}
