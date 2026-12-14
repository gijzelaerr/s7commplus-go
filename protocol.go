// Package s7commplus is an unofficial pure-Go client for the Siemens S7CommPlus protocol
// of S7-1200 and S7-1500 PLCs.
//
// The codecs follow lean-s7commplus, whose conformance corpus they pass, and the session
// behaviour follows the Python s7commplus package; the constants are those of
// s7commplus/protocol.py, which cites the Wireshark S7CommPlus dissector and
// thomas-v2/S7CommPlusDriver for them. Only test against an isolated, non-safety-critical
// controller.
package s7commplus

// ProtocolID is the first byte of every S7CommPlus frame and of its trailer.
const ProtocolID = 0x72

// Frame versions (the second byte of a frame).
const (
	VersionV1          = 0x01
	VersionV2          = 0x02
	VersionV3          = 0x03
	VersionSystemEvent = 0xfe
)

// Opcodes: the first byte of a message.
const (
	OpcodeRequest      = 0x31
	OpcodeResponse     = 0x32
	OpcodeNotification = 0x33
	OpcodeResponse2    = 0x02 // seen on some older firmware
)

// Function codes.
const (
	FunctionError              = 0x04b1
	FunctionExplore            = 0x04bb
	FunctionCreateObject       = 0x04ca
	FunctionDeleteObject       = 0x04d4
	FunctionSetVariable        = 0x04f2
	FunctionGetVariable        = 0x04fc
	FunctionGetLink            = 0x0524
	FunctionSetMultiVariables  = 0x0542
	FunctionGetMultiVariables  = 0x054c
	FunctionSetVarSubstreamed  = 0x057c
	FunctionGetVarSubstreamed  = 0x0586
	FunctionGetVariablesAddres = 0x0590
	FunctionInitSSL            = 0x05b3
)

// Element ids of the object serialization.
const (
	ElementStartOfObject     = 0xa1
	ElementTerminatingObject = 0xa2
	ElementAttribute         = 0xa3
	ElementRelation          = 0xa4
	ElementVartypeList       = 0xab
	ElementVarnameList       = 0xac
)

// Datatypes of a PValue.
const (
	TypeNull      = 0x00
	TypeBool      = 0x01
	TypeUSInt     = 0x02
	TypeUInt      = 0x03
	TypeUDInt     = 0x04
	TypeULInt     = 0x05
	TypeSInt      = 0x06
	TypeInt       = 0x07
	TypeDInt      = 0x08
	TypeLInt      = 0x09
	TypeByte      = 0x0a
	TypeWord      = 0x0b
	TypeDWord     = 0x0c
	TypeLWord     = 0x0d
	TypeReal      = 0x0e
	TypeLReal     = 0x0f
	TypeTimestamp = 0x10
	TypeTimespan  = 0x11
	TypeRID       = 0x12
	TypeAID       = 0x13
	TypeBlob      = 0x14
	TypeWString   = 0x15
	TypeVariant   = 0x16
	TypeStruct    = 0x17
	TypeS7String  = 0x19
)

// Object and attribute ids.
const (
	IDNativeThePLCProgram        = 3
	IDNativeTheCPUExecUnit       = 52
	IDGetNewRIDOnServer          = 211
	IDObjectVariableTypeName     = 233
	IDClassSubscriptions         = 255
	IDObjectServerSessionContain = 285
	IDClassServerSession         = 287
	IDObjectNullServerSession    = 288
	IDServerSessionClientRID     = 300
	IDServerSessionRequest       = 303
	IDServerSessionRole          = 299
	IDServerSessionRoles         = 305
	IDServerSessionVersion       = 306
	IDObjectOMSTypeInfoContainer = 537
	IDObjectQualifier            = 1256
	IDParentRID                  = 1257
	IDCompositionAID             = 1258
	IDKeyQualifier               = 1259
	IDEffectiveProtectionLevel   = 1842
	IDSessionSetupLegitimation   = 1830
	IDDBValueActual              = 2550
	IDBlockBlockNumber           = 2521
	IDDBClass                    = 2574
	IDControllerAreaValueActual  = 3736
	IDDBAccessAreaBase           = 0x8a0e0000
	LIDClassicBlob               = 3
)

// Controller memory areas, as access areas of a symbolic or absolute address.
const (
	AreaInputs  = 80
	AreaOutputs = 81
	AreaMarkers = 82
)

// The TSAPs an S7CommPlus client connects with.
const (
	LocalTSAP  = 0x0600
	RemoteTSAP = "SIMATIC-ROOT-HMI"
)

func readFunction(function uint16) bool {
	switch function {
	case FunctionGetMultiVariables, FunctionExplore, FunctionGetVarSubstreamed, FunctionGetLink,
		FunctionGetVariable, FunctionGetVariablesAddres:
		return true
	}
	return false
}

func flags34Function(function uint16) bool {
	switch function {
	case FunctionDeleteObject, FunctionExplore, FunctionGetMultiVariables, FunctionGetVarSubstreamed,
		FunctionSetMultiVariables, FunctionSetVariable:
		return true
	}
	return false
}
