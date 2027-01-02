package s7commplus

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/gijzelaerr/s7commplus-go/sessionkey"
)

// requestCase is one entry of testdata/requests.json, written by
// integration/request_vectors.py from the Python s7commplus client.
type requestCase struct {
	Name       string      `json:"name"`
	Hex        string      `json:"hex"`
	Fixed      bool        `json:"fixed"`
	Reads      [][3]uint32 `json:"reads"`
	Writes     [][3]any    `json:"writes"`
	Area       []uint32    `json:"area"`
	Symbolic   [][3]any    `json:"symbolic"`
	Object     uint32      `json:"object"`
	Role       uint32      `json:"role"`
	Address    uint32      `json:"address"`
	Attributes []uint32    `json:"attributes"`
	Session    uint32      `json:"session"`
	Sequence   uint16      `json:"sequence"`
	SSV        string      `json:"ssv"`
	Print      string      `json:"fingerprint"`
	Blob       string      `json:"blob"`
	SessionKey string      `json:"session_key"`
	Password   string      `json:"password"`
	Username   string      `json:"username"`
	Challenge  string      `json:"challenge"`
	OMS        string      `json:"oms"`

	Tail          int      `json:"tail"`
	Container     uint32   `json:"container"`
	CycleMs       uint32   `json:"cycle_ms"`
	CreditLimit   int16    `json:"credit_limit"`
	ChangeCounter byte     `json:"change_counter"`
	Items         [][5]any `json:"items"`
	UnixNS        int64    `json:"unix_ns"`
	State         int32    `json:"state"`
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestRequestsMatchPython(t *testing.T) {
	raw, err := os.ReadFile("testdata/requests.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []requestCase
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	seen := 0
	for _, tc := range cases {
		t.Run(tc.Name, func(t *testing.T) {
			var got []byte
			switch tc.Name {
			case "read fixed=true", "read fixed=True", "read fixed=False":
				var as []Address
				for _, r := range tc.Reads {
					as = append(as, DBAddress(uint16(r[0]), r[1], r[2]))
				}
				got = buildReadPayload(as, tc.Fixed)
			case "write fixed=True", "write fixed=False":
				var items []WriteItem
				for _, w := range tc.Writes {
					data := mustHex(t, w[2].(string))
					items = append(items, WriteItem{
						Address: DBAddress(uint16(w[0].(float64)), uint32(w[1].(float64)), uint32(len(data))),
						Value:   BlobValue(data),
					})
				}
				got = buildWritePayload(items, tc.Fixed)
			case "area read fixed=True", "area read fixed=False":
				got = buildReadPayload([]Address{AreaAddress(tc.Area[0], tc.Area[1], tc.Area[2])}, tc.Fixed)
			case "symbolic read fixed=True", "symbolic read fixed=False":
				var as []Address
				for _, s := range tc.Symbolic {
					a := Address{Area: uint32(s[0].(float64)), SymbolCRC: uint32(s[2].(float64))}
					for _, l := range s[1].([]any) {
						a.LIDs = append(a.LIDs, uint32(l.(float64)))
					}
					as = append(as, a)
				}
				got = buildReadPayload(as, tc.Fixed)
			case "get var substreamed fixed=True", "get var substreamed fixed=False":
				got = buildGetVarSubstreamedPayload(tc.Object, tc.Address, tc.Fixed)
			case "explore", "explore no attributes":
				got = buildExplorePayload(tc.Object, tc.Attributes)
			case "create object", "create object role 1":
				var s session
				got = s.encodeCreateObject(tc.Role).frame
			case "session setup":
				s := session{id: tc.Session, sequence: tc.Sequence, version: VersionV1, serverSessionVersion: mustHex(t, tc.SSV)}
				got = s.encodeSessionSetup(nil).frame
			case "delete session":
				s := session{id: tc.Session, sequence: tc.Sequence, version: VersionV1}
				got = s.encodeDeleteSession()
			case "activation":
				got = buildActivationPayload(tc.Session, tc.Sequence)
			case "legitimation":
				got = buildLegitimationPayload(tc.Session, mustHex(t, tc.Blob))
			case "init ssl":
				var s session
				got = s.encodeInitSSL().frame
			case "tls challenge read":
				got = buildGetVarSubstreamedPayload(tc.Session, IDServerSessionRequest, false)
			case "legacy legitimation":
				answer, err := LegacyLegitimationResponse(tc.Password, mustHex(t, tc.Challenge))
				if err != nil {
					t.Fatal(err)
				}
				got = buildLegacyLegitimationPayload(tc.Session, answer)
			case "subscription create":
				var items []SubscriptionItem
				for _, it := range tc.Items {
					var lids []uint32
					for _, l := range it[1].([]any) {
						lids = append(lids, uint32(l.(float64)))
					}
					items = append(items, SubscriptionItem{
						Area: uint32(it[0].(float64)), LIDs: lids, SubArea: uint32(it[2].(float64)),
						SymbolCRC: uint32(it[3].(float64)), ReferenceID: uint32(it[4].(float64)),
					})
				}
				payload, tail, err := buildSubscriptionPayload(tc.Container, items, tc.CycleMs, tc.CreditLimit, tc.ChangeCounter, 0x7FFFC001)
				if err != nil {
					t.Fatal(err)
				}
				if tail != tc.Tail {
					t.Errorf("subscription create: IntegrityId tail %d, want %d", tail, tc.Tail)
				}
				got = payload
			case "subscription delete fixed=True", "subscription delete fixed=False":
				got = buildDeleteSubscriptionPayload(tc.Object, tc.Fixed)
			case "clock read":
				got = buildGetVarSubstreamedPayload(IDNativeTheCPUCommon, IDCPUCommonTime, false)
			case "clock write":
				var err error
				if got, err = buildClockWritePayload(time.Unix(0, tc.UnixNS)); err != nil {
					t.Fatal(err)
				}
			case "operating state 1", "operating state 3":
				got = buildOperatingStatePayload(OperatingStateRequest(tc.State))
			case "subscription credit":
				s := session{id: tc.Session, sequence: tc.Sequence, version: VersionV1}
				got = s.encodeRequestFlags(FunctionSetVariable, buildSetVariablePayload(tc.Object, idSubscriptionCreditLimit, []byte{0x00, TypeInt, 0, 15}), 4, 0x74).frame
			case "new legitimation user=", "new legitimation user=admin":
				answer, err := NewLegitimationResponse(tc.Password, tc.Username, mustHex(t, tc.Challenge), mustHex(t, tc.OMS))
				if err != nil {
					t.Fatal(err)
				}
				got = buildNewLegitimationPayload(tc.Session, answer)
			default:
				switch {
				case strings.HasPrefix(tc.Name, "security key "):
					pk, family, err := sessionkey.PublicKey(tc.Print)
					if err != nil {
						t.Fatal(err)
					}
					got = encodeSecurityKey(pk, family, mustHex(t, tc.Blob), mustHex(t, tc.SessionKey))
				case strings.HasPrefix(tc.Name, "keyed session setup "):
					pk, family, err := sessionkey.PublicKey(tc.Print)
					if err != nil {
						t.Fatal(err)
					}
					s := session{id: tc.Session, sequence: tc.Sequence, version: VersionV1, serverSessionVersion: mustHex(t, tc.SSV)}
					got = s.encodeSessionSetup(encodeSecurityKey(pk, family, mustHex(t, tc.Blob), mustHex(t, tc.SessionKey))).frame
				case strings.HasPrefix(tc.Name, "identification read "):
					object := uint32(IDNativeTheIMData)
					if tc.Address == IDObjectVariableTypeName {
						object = IDNativeTheCPUCommon
					}
					got = buildGetVarSubstreamedPayload(object, tc.Address, false)
				case strings.HasPrefix(tc.Name, "challenge read "):
					_, family, err := sessionkey.PublicKey(tc.Print)
					if err != nil {
						t.Fatal(err)
					}
					got, _ = buildChallengeReadPayload(family, tc.Session, tc.Sequence)
				default:
					t.Fatalf("no Go builder for case %q", tc.Name)
				}
			}
			seen++
			if want := mustHex(t, tc.Hex); !bytes.Equal(got, want) {
				t.Errorf("Go builds\n%x\nPython builds\n%x", got, want)
			}
		})
	}
	if seen < 42 {
		t.Errorf("only %d request cases ran", seen)
	}
}

// PLCSIM puts every reply's IntegrityId after the body; the emulator leads with it.
func TestPlcsimResponseIntegrity(t *testing.T) {
	for _, function := range []uint16{FunctionGetMultiVariables, FunctionSetMultiVariables, FunctionSetVariable,
		FunctionCreateObject, FunctionDeleteObject, FunctionGetVarSubstreamed, FunctionExplore} {
		if kind, fill := responseIntegrity(false, sessionkey.FamilyPlcsim, function); kind != integrityAfterBody || fill != 0 {
			t.Errorf("function %04x: got %v/%d, want after the body", function, kind, fill)
		}
	}
	if kind, _ := responseIntegrity(true, sessionkey.FamilyPlcsim, FunctionSetVariable); kind != integrityLeading {
		t.Errorf("emulator PLCSIM SetVariable: got %v, want leading", kind)
	}
}

// The role is only in the request when asked for: with role 1 an S7-1200 was reported to
// refuse the client while TIA Portal is online (gijzelaerr/s7commplus-python#11).
func TestCreateObjectRole(t *testing.T) {
	attribute := []byte{0xa3, 0x82, 0x2b}
	var s session
	if frame := s.encodeCreateObject(0).frame; bytes.Contains(frame, attribute) {
		t.Errorf("a role is sent without asking for one: %x", frame)
	}
	if frame := s.encodeCreateObject(2).frame; !bytes.Contains(frame, append(attribute, 0x00, TypeUDInt, 2)) {
		t.Errorf("role 2 is not sent: %x", frame)
	}
}
