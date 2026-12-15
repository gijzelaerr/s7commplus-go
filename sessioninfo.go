package s7commplus

// The ServerSession.Role bit seen set on secured (SessionKey-protected) PLCs in TIA
// Portal captures (s7commplus SERVER_SESSION_ROLE_SECURED_BIT; not verified on a PLC).
const ServerSessionRoleSecuredBit = 0x20000000

// The ServerSessionVersion elements of the OMS versions (s7commplus legitimation.py).
const (
	sessionVersionSystemOMS  = 315
	sessionVersionProjectOMS = 316
)

// SecuredSession reports whether the PLC's ServerSession.Role has the secured bit,
// which suggests SessionKey authentication is required. False without a role.
func (c *Client) SecuredSession() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.s.role != nil && *c.s.role&ServerSessionRoleSecuredBit != 0
}

// ServerSessionRoles is the ServerSession.Roles mask (attribute 305), when the PLC sent
// it. The bits are not decoded.
func (c *Client) ServerSessionRoles() (uint32, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.s.roles == nil {
		return 0, false
	}
	return *c.s.roles, true
}

// SessionKeyFingerprint is the public key of the V1 SessionKey in use, "family:key id";
// ok is false on TLS or without a session key.
func (c *Client) SessionKeyFingerprint() (string, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.s.sessionKey == nil || c.s.tls || c.s.keyFingerprint == "" {
		return "", false
	}
	return c.s.keyFingerprint, true
}

// OMSVersion is the OMS version of a session: SystemOMS (64..448, V1..V7) and the
// loaded project's ProjectOMS, where an explicit 0 means no project is loaded.
type OMSVersion struct {
	System uint32
	// Project is nil when the PLC did not send it.
	Project *uint32
}

// SessionOMSVersion reads the OMS versions from the ServerSessionVersion; ok is false
// when it carries no SystemOMS, as with the bare UDINT older PLCs and emulators send.
func (c *Client) SessionOMSVersion() (OMSVersion, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return sessionOMSVersion(c.s.serverSessionVersion)
}

func sessionOMSVersion(raw []byte) (OMSVersion, bool) {
	elements := structElementUints(raw)
	system, ok := elements[sessionVersionSystemOMS]
	if !ok {
		return OMSVersion{}, false
	}
	v := OMSVersion{System: system}
	if project, ok := elements[sessionVersionProjectOMS]; ok {
		v.Project = &project
	}
	return v, true
}

// structElementUints walks the elements of a struct value ([flags][STRUCT][u32 id]
// elements... terminator) at their boundaries and returns the UDINT ones by key. It
// stops at the terminator, at an element it cannot size, or at damage
// (s7commplus iter_struct_elements).
func structElementUints(raw []byte) map[uint32]uint32 {
	out := map[uint32]uint32{}
	if len(raw) < 2 || raw[1] != TypeStruct {
		return out
	}
	c := &cursor{data: raw, offset: 6}
	for c.offset < len(raw) {
		key, err := c.vu32()
		if err != nil || key == 0 || c.remaining() < 2 {
			return out
		}
		flags, datatype := raw[c.offset], raw[c.offset+1]
		c.offset += 2
		switch {
		case flags&0x10 == 0 && datatype == TypeUDInt:
			v, err := c.vu32()
			if err != nil {
				return out
			}
			out[key] = v
		case flags&0x10 == 0 && (datatype == TypeWString || datatype == TypeBlob || datatype == TypeS7String):
			length, err := c.vu32()
			if err != nil || uint64(length) > uint64(c.remaining()) {
				return out
			}
			c.offset += int(length)
		default:
			return out
		}
	}
	return out
}

// DeviceString is the device string of the session's ServerSessionVersion, such as
// "1;6ES7 512-1SK01-0AB0 ;V1.8"; ok is false when the PLC sent none.
func (c *Client) DeviceString() (string, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return SessionVersionString(c.s.serverSessionVersion)
}
