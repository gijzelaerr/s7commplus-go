package s7commplus

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"time"
)

// TLS inside COTP. After InitSSL, S7CommPlus carries TLS records as the payload of COTP
// data units: TPKT and COTP stay in the clear, so the TLS session runs over cotpConn,
// not over the TCP connection (s7commplus SessionCore, "InitSSL and TLS inside COTP").

// omsExporterLabel and omsExporterLength define the OMS secret that the new password
// legitimation is keyed from: the RFC 8446 exporter with this label and no context
// (s7commplus _tls.py).
const (
	omsExporterLabel  = "EXPERIMENTAL_OMS"
	omsExporterLength = 32
)

// cotpConn is a net.Conn whose reads return the data of COTP data units and whose
// writes send COTP data units, for crypto/tls.
type cotpConn struct {
	iso          *isoConn
	pending      []byte
	readDeadline time.Time
}

// maxTLSUnit is the most bytes one COTP data unit of TLS records carries: below the
// 1024-byte TPDU s7commplus negotiates, as s7commplus-lean sends them.
const maxTLSUnit = 1000

func (c *cotpConn) Read(b []byte) (int, error) {
	for len(c.pending) == 0 {
		data, err := c.iso.receive(c.readDeadline)
		if err != nil {
			return 0, err
		}
		c.pending = data
	}
	n := copy(b, c.pending)
	c.pending = c.pending[n:]
	return n, nil
}

func (c *cotpConn) Write(b []byte) (int, error) {
	unit := min(maxTLSUnit, c.iso.pduSize-3)
	for sent := 0; sent < len(b); {
		end := min(len(b), sent+unit)
		if err := c.iso.send(b[sent:end]); err != nil {
			return sent, err
		}
		sent = end
	}
	return len(b), nil
}

func (c *cotpConn) Close() error                       { return c.iso.close() }
func (c *cotpConn) LocalAddr() net.Addr                { return c.iso.conn.LocalAddr() }
func (c *cotpConn) RemoteAddr() net.Addr               { return c.iso.conn.RemoteAddr() }
func (c *cotpConn) SetDeadline(t time.Time) error      { c.readDeadline = t; return nil }
func (c *cotpConn) SetReadDeadline(t time.Time) error  { c.readDeadline = t; return nil }
func (c *cotpConn) SetWriteDeadline(t time.Time) error { return nil }

// tlsSource delivers the plaintext of the TLS session to the PDU stream, one record's
// worth at a time.
type tlsSource struct {
	conn *tls.Conn
	buf  []byte
}

func (s *tlsSource) receive(deadline time.Time) ([]byte, error) {
	if s.buf == nil {
		s.buf = make([]byte, 1<<16)
	}
	_ = s.conn.SetReadDeadline(deadline)
	n, err := s.conn.Read(s.buf)
	if n > 0 {
		return append([]byte(nil), s.buf[:n]...), nil
	}
	if err == nil {
		return nil, nil
	}
	if errors.Is(err, ErrConnection) || errors.Is(err, ErrTimeout) {
		return nil, err
	}
	return nil, transportError("TLS receive", err)
}

// The TLS 1.2 cipher suites s7commplus offers (_S7_CIPHERS) that crypto/tls has; TLS 1.3
// uses crypto/tls's suites. AES256-SHA256 is not in crypto/tls.
var s7CipherSuites = []uint16{
	tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
	tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
	tls.TLS_RSA_WITH_AES_128_GCM_SHA256,
	tls.TLS_RSA_WITH_AES_256_GCM_SHA384,
	tls.TLS_RSA_WITH_AES_128_CBC_SHA256,
}

// tlsConfig is the TLS client configuration of an S7CommPlus session: TLS 1.2 or 1.3,
// s7commplus's TLS 1.2 suites, X25519 as the only group (PLCs reset the connection on
// groups they do not know), no session tickets. The PLC certificate is verified
// against TLSRootCAs (with the host name, as s7commplus does with tls_ca), pinned by
// TLSCertFingerprint, or both; TLSInsecureSkipVerify accepts any certificate.
func tlsConfig(o Options, host string) (*tls.Config, error) {
	if o.TLSRootCAs == nil && o.TLSCertFingerprint == nil && !o.TLSInsecureSkipVerify {
		return nil, fmt.Errorf("%w: TLS needs TLSRootCAs, TLSCertFingerprint or TLSInsecureSkipVerify", ErrCertificate)
	}
	if o.TLSCertFingerprint != nil && len(o.TLSCertFingerprint) != sha256.Size {
		return nil, fmt.Errorf("%w: TLSCertFingerprint must be a 32-byte SHA-256 digest", ErrCertificate)
	}
	config := &tls.Config{
		MinVersion:             tls.VersionTLS12,
		CipherSuites:           s7CipherSuites,
		CurvePreferences:       []tls.CurveID{tls.X25519},
		SessionTicketsDisabled: true,
		Certificates:           o.TLSCertificates,
	}
	if o.TLSRootCAs != nil {
		config.RootCAs = o.TLSRootCAs
		config.ServerName = host
	} else {
		// No CA: the certificate is pinned or accepted as it is; VerifyConnection checks
		// the pin.
		config.InsecureSkipVerify = true
	}
	pin := o.TLSCertFingerprint
	config.VerifyConnection = func(state tls.ConnectionState) error {
		if pin == nil {
			return nil
		}
		if len(state.PeerCertificates) == 0 {
			return fmt.Errorf("%w: PLC did not present a TLS certificate to pin", ErrCertificate)
		}
		observed := sha256.Sum256(state.PeerCertificates[0].Raw)
		if !bytes.Equal(observed[:], pin) {
			return fmt.Errorf("%w: PLC TLS certificate does not match the pinned fingerprint (expected %x, got %x)",
				ErrCertificate, pin, observed)
		}
		return nil
	}
	return config, nil
}

// startTLS sends InitSSL in the clear and runs the TLS handshake inside COTP, then
// switches the PDU stream to the TLS plaintext. It keeps the OMS exporter secret, which
// only a TLS 1.3 session has (s7commplus derives it from TLS 1.3 only).
func (c *Client) startTLS(host string) error {
	config, err := tlsConfig(c.opts, host)
	if err != nil {
		return err
	}
	p := c.s.encodeInitSSL()
	if err := c.conn.send(p.frame); err != nil {
		return err
	}
	if _, _, err := c.awaitReply(p, c.stepDeadline()); err != nil {
		return fmt.Errorf("InitSSL: %w", err)
	}
	c.cotp = &cotpConn{iso: c.conn}
	conn := tls.Client(c.cotp, config)
	_ = conn.SetDeadline(c.stepDeadline())
	if err := conn.Handshake(); err != nil {
		if errors.Is(err, ErrCertificate) || errors.Is(err, ErrTimeout) {
			return err
		}
		var verify *tls.CertificateVerificationError
		if errors.As(err, &verify) {
			return fmt.Errorf("%w: PLC TLS certificate failed verification: %v", ErrCertificate, verify.Err)
		}
		return fmt.Errorf("%w: TLS handshake with the PLC did not complete: %v", ErrConnection, err)
	}
	state := conn.ConnectionState()
	if len(state.PeerCertificates) > 0 {
		sum := sha256.Sum256(state.PeerCertificates[0].Raw)
		c.peerFingerprint = sum[:]
	}
	if state.Version == tls.VersionTLS13 {
		if secret, err := state.ExportKeyingMaterial(omsExporterLabel, nil, omsExporterLength); err == nil {
			c.omsSecret = secret
		}
	}
	c.tls = conn
	c.tlsState = state
	c.stream = &pduStream{source: &tlsSource{conn: conn}}
	c.s.tls = true
	return nil
}

// sendFrame sends one S7CommPlus frame: inside TLS once it is up, in a COTP data unit
// before.
func (c *Client) sendFrame(frame []byte) error {
	if c.tls != nil {
		_ = c.conn.conn.SetWriteDeadline(time.Now().Add(c.conn.writeTimeout()))
		if _, err := c.tls.Write(frame); err != nil {
			if errors.Is(err, ErrConnection) || errors.Is(err, ErrTimeout) {
				return err
			}
			return transportError("TLS send", err)
		}
		return nil
	}
	return c.conn.send(frame)
}

// TLSVersion describes the session's TLS version and cipher suite, such as "TLSv1.3
// TLS_AES_128_GCM_SHA256", or is empty without TLS.
func (c *Client) TLSVersion() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.tls == nil {
		return ""
	}
	name := "TLSv1.2"
	if c.tlsState.Version == tls.VersionTLS13 {
		name = "TLSv1.3"
	}
	return name + " " + tls.CipherSuiteName(c.tlsState.CipherSuite)
}

// PeerCertificateFingerprint is the SHA-256 of the certificate the PLC presented in the
// TLS handshake, or nil without TLS.
func (c *Client) PeerCertificateFingerprint() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]byte(nil), c.peerFingerprint...)
}

// LoadCertPool reads PEM certificates, such as a PLC's CA, into a pool for
// Options.TLSRootCAs.
func LoadCertPool(pem []byte) (*x509.CertPool, error) {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("%w: no PEM certificate found", ErrCertificate)
	}
	return pool, nil
}
