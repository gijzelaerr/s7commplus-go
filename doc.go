// Package s7commplus is a pure-Go client for the Siemens S7CommPlus protocol, the
// protocol S7-1200 and S7-1500 PLCs speak to TIA Portal and HMIs. It needs no cgo and
// only the standard library.
//
// This is an unofficial implementation. It has been tested against the s7commplus
// Python emulator only; connect it to an isolated, non-safety-critical controller.
//
// # Connecting
//
// [Dial] or [DialHostPort] opens a session. Without [Options] it sets up a plain V1
// session, or a V1 SessionKey session when the PLC asks for one (S7-1200, S7-1500 and
// S7-PLCSIM Advanced without TLS; a PLC that does not name its public key gets each bundled key of its
// family in turn, or Options.SessionKeyFingerprint):
//
//	client, err := s7commplus.DialHostPort(ctx, "192.168.0.1", 102, nil)
//	if err != nil {
//		return err
//	}
//	defer client.Close()
//
// Set [Options].TLS for a TLS session, and check the PLC certificate with
// TLSCertFingerprint (the SHA-256 of a self-signed certificate) or TLSRootCAs.
// [Options].Password legitimates the session with the exchange the firmware expects.
//
// # Reading and writing
//
// [Client.ReadDB], [Client.WriteDB], [Client.ReadArea] and [Client.WriteArea] access
// bytes of a data block or of the I, Q and M areas. [Client.ReadMulti] and
// [Client.WriteMulti] batch many items, split over several requests when needed.
//
// Tags are addressed by name, as TIA Portal shows them: [Client.ReadValue] and
// [Client.WriteValue] convert leaves, structs and arrays to and from Go values, and
// [Client.Symbols] lists every tag of every data block and of the process areas.
//
// # Subscriptions and alarms
//
// [Client.Subscribe] asks the PLC to report changes of a set of items, which
// [Client.ReceiveNotification] returns. [Client.ReadAlarms] reads the active alarms and
// [Client.SubscribeAlarms] with [Client.ReceiveAlarms] follows them. Alarm texts can name
// text lists; [Client.TextLists] reads those, and [Client.ReadAlarmsWith] and
// [Client.ReceiveAlarmsWith] fill them in. [Client.AlarmTexts], [Client.AlarmClasses] and
// [Client.Languages] read the configured texts, the alarm classes and the project languages.
//
// # Program and device
//
// [Client.CPUState], [Client.SetOperatingState], [Client.ReadIdentification],
// [Client.PLCTime] and [Client.SetPLCTime] manage the CPU. [Client.ProgramObjects] and
// [Client.BlockProperties] describe the program, and [Client.GetComments] the comments
// typed in TIA Portal. Comments come compressed against Siemens preset dictionaries that
// this module does not ship (they are LGPL-3.0); load them with [LoadZlibDictionaries].
// [Client.ProgramStructure] gives the folders the blocks are in, [Client.FindBlock] a block
// by its type and name or number, and [Symbol].Declared whether a tag is retentive and what
// an HMI may do with it.
//
// [Client.CycleTime], [Client.MemoryUsage] and [Client.CommunicationLimits] read the state of
// the CPU and what it allows its clients. [Client.TakeSnapshot] reads every value of a data
// block at once; [Client.LoadSnapshot] and [Client.ResetToStartValues] write a snapshot or
// the start values back, in a session with [Options].SessionRole 1.
//
// # Traces and block watches
//
// [Client.Traces] and [Client.StoredTraces] read the PLC's trace jobs and saved measurements.
// [Client.CreateTrace] installs a trace job and [Client.CreateBlockWatch] has the PLC report
// the values inside a running block. The byte strings that say what to record are those of a
// trace that TIA Portal made. Installing jobs changes the PLC and was never run on one.
//
// # Errors
//
// Errors match [ErrConnection], [ErrProtocol], [ErrTimeout], [ErrIntegrity],
// [ErrAuthentication], [ErrCertificate] or [ErrPLC] with [errors.Is]. A PLC error for a
// request or an item leaves the session open; any other failure closes it.
// [Client.Reconnect] sets up a new session, and [Options].AutoReconnect does so for reads.
//
// # Conformance
//
// The codecs pass the conformance corpus of s7commplus-lean, a Lean 4 model of the
// protocol, and the session behaviour follows the Python s7commplus package, whose
// request bytes and decodes the tests compare with.
package s7commplus
