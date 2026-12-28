package connectors

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/staturix/staturix-collector/internal/config"
	"github.com/staturix/staturix-collector/internal/schema"
)

// ActiveDirectoryConnector queries an on-prem Active Directory Domain Controller
// strictly over LDAPS (TCP 636, TLS 1.2+) using pure Go stdlib ASN.1/BER encoding.
// Requests zero attributes (RFC 4511 "1.1") and counts SearchResultEntry frames in RAM (zero PII).
type ActiveDirectoryConnector struct {
	domain    string
	cfg       config.ConnectorConfig
	tlsConfig *tls.Config // optional test override
}

func NewActiveDirectoryConnector(domain string, cfg config.ConnectorConfig) *ActiveDirectoryConnector {
	return &ActiveDirectoryConnector{domain: domain, cfg: cfg}
}

func (c *ActiveDirectoryConnector) Name() string   { return "active_directory" }
func (c *ActiveDirectoryConnector) Domain() string { return c.domain }

const (
	ldapOIDPagedResults = "1.2.840.113556.1.4.319"
	adBitMatchOID       = "1.2.840.113556.1.4.803"
	ldapPageSize        = 500
	// Windows FILETIME epoch delta: seconds between 1601-01-01 and 1970-01-01
	winFileTimeEpochDelta = 11644473600
)

func (c *ActiveDirectoryConnector) Collect(ctx context.Context, tenantID, collectorVersion string, mock bool) (*schema.TelemetryEnvelope, error) {
	if mock {
		return schema.NewEnvelope(tenantID, collectorVersion, c.Name(), c.domain, schema.HealthHealthy, map[string]float64{
			"endpoints_discovered_active_30d": 3980,
			"endpoints_discovered_total":      4250,
			"servers_discovered_active_30d":   240,
			"privileged_accounts_discovered":  465,
		}), nil
	}

	addr, serverName, err := parseLDAPSAddress(c.cfg.BaseURL)
	if err != nil {
		return nil, fmt.Errorf("active_directory: %w", err)
	}
	baseDN := strings.TrimSpace(c.cfg.BaseDN)
	if baseDN == "" {
		return nil, fmt.Errorf("active_directory: base_dn is required (e.g., DC=bank,DC=local)")
	}

	bindDN := strings.TrimSpace(os.Getenv(c.cfg.UsernameEnv))
	bindPass := os.Getenv(c.cfg.PasswordEnv)
	if bindDN == "" || bindPass == "" {
		return nil, fmt.Errorf("active_directory: set local env vars %s and %s", c.cfg.UsernameEnv, c.cfg.PasswordEnv)
	}

	tlsCfg, err := c.buildTLSConfig(serverName)
	if err != nil {
		return nil, fmt.Errorf("active_directory tls config: %w", err)
	}

	timeout := time.Duration(c.cfg.TimeoutSeconds) * time.Second
	if timeout <= 0 {
		timeout = 30 * time.Second
	}

	dialer := &net.Dialer{Timeout: timeout}
	rawConn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("active_directory dial %s: %w", addr, err)
	}
	tlsConn := tls.Client(rawConn, tlsCfg)
	if deadline, ok := ctx.Deadline(); ok {
		_ = tlsConn.SetDeadline(deadline)
	} else {
		_ = tlsConn.SetDeadline(time.Now().Add(timeout))
	}
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		_ = tlsConn.Close()
		return nil, fmt.Errorf("active_directory ldaps handshake: %w", err)
	}

	client := &ldapsClient{
		conn: tlsConn,
		r:    bufio.NewReaderSize(tlsConn, 32*1024),
	}
	defer client.close()

	if err := client.bindSimple(bindDN, bindPass); err != nil {
		return nil, fmt.Errorf("active_directory bind failed: %w", err)
	}

	// Windows FILETIME for 30 days ago (100-nanosecond intervals since 1601-01-01)
	cutoff30d := time.Now().UTC().Add(-30 * 24 * time.Hour)
	winFileTime30d := strconv.FormatInt((cutoff30d.Unix()+winFileTimeEpochDelta)*10000000, 10)

	notDisabledComputer := berNot(berExtensibleMatch(adBitMatchOID, "userAccountControl", "2"))

	// 1. Enabled computers total: (&(objectCategory=computer)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))
	filterTotalComputers := berAnd(
		berEquality("objectCategory", "computer"),
		notDisabledComputer,
	)
	totalComputers, err := client.countSearch(baseDN, filterTotalComputers)
	if err != nil {
		return nil, fmt.Errorf("active_directory total computers search: %w", err)
	}

	// 2. Active enabled computers (lastLogonTimestamp >= 30d)
	filterActiveComputers := berAnd(
		berEquality("objectCategory", "computer"),
		notDisabledComputer,
		berGreaterOrEqual("lastLogonTimestamp", winFileTime30d),
	)
	activeComputers, err := client.countSearch(baseDN, filterActiveComputers)
	if err != nil {
		return nil, fmt.Errorf("active_directory active computers search: %w", err)
	}

	// 3. Active enabled servers (operatingSystem=*Server* & lastLogonTimestamp >= 30d)
	filterActiveServers := berAnd(
		berEquality("objectCategory", "computer"),
		notDisabledComputer,
		berSubstringsAny("operatingSystem", "Server"),
		berGreaterOrEqual("lastLogonTimestamp", winFileTime30d),
	)
	activeServers, err := client.countSearch(baseDN, filterActiveServers)
	if err != nil {
		return nil, fmt.Errorf("active_directory active servers search: %w", err)
	}

	// 4. Enabled privileged accounts (adminCount=1)
	filterPrivileged := berAnd(
		berEquality("objectCategory", "person"),
		berEquality("objectClass", "user"),
		berEquality("adminCount", "1"),
		notDisabledComputer,
	)
	privAccounts, err := client.countSearch(baseDN, filterPrivileged)
	if err != nil {
		return nil, fmt.Errorf("active_directory privileged accounts search: %w", err)
	}

	if totalComputers == 0 && privAccounts == 0 {
		return schema.NewFailureEnvelope(
			tenantID, collectorVersion, c.Name(), c.domain,
			schema.OutcomeInvalid, schema.HealthUnknown, "empty_ad_inventory",
		), nil
	}

	metrics := map[string]float64{
		"endpoints_discovered_active_30d": float64(activeComputers),
		"endpoints_discovered_total":      float64(totalComputers),
		"servers_discovered_active_30d":   float64(activeServers),
		"privileged_accounts_discovered":  float64(privAccounts),
	}
	return schema.NewEnvelope(tenantID, collectorVersion, c.Name(), c.domain, schema.HealthHealthy, metrics), nil
}

func (c *ActiveDirectoryConnector) buildTLSConfig(serverName string) (*tls.Config, error) {
	if c.tlsConfig != nil {
		clone := c.tlsConfig.Clone()
		if clone.ServerName == "" {
			clone.ServerName = serverName
		}
		return clone, nil
	}
	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		ServerName: serverName,
	}
	if c.cfg.CACertPath != "" {
		caBytes, err := os.ReadFile(c.cfg.CACertPath)
		if err != nil {
			return nil, fmt.Errorf("read CA cert %s: %w", c.cfg.CACertPath, err)
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(caBytes) {
			return nil, fmt.Errorf("invalid PEM in CA cert %s", c.cfg.CACertPath)
		}
		tlsCfg.RootCAs = pool
	}
	return tlsCfg, nil
}

func parseLDAPSAddress(raw string) (addr string, serverName string, err error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", "", errors.New("base_url is required (e.g., ldaps://dc.internal.bank.local:636)")
	}
	if strings.HasPrefix(strings.ToLower(s), "ldap://") {
		return "", "", errors.New("plaintext ldap:// is forbidden; use ldaps:// over TLS 1.2+ (port 636)")
	}
	if !strings.Contains(s, "://") {
		s = "ldaps://" + s
	}
	u, err := url.Parse(s)
	if err != nil {
		return "", "", fmt.Errorf("invalid ldaps base_url: %w", err)
	}
	if !strings.EqualFold(u.Scheme, "ldaps") {
		return "", "", fmt.Errorf("unsupported scheme %q; use ldaps://", u.Scheme)
	}
	host := u.Hostname()
	if host == "" {
		return "", "", errors.New("missing host in ldaps base_url")
	}
	port := u.Port()
	if port == "" {
		port = "636"
	}
	return net.JoinHostPort(host, port), host, nil
}

// --- Pure Go stdlib RFC 4511 LDAPv3 BER Client ---

type ldapsClient struct {
	conn   net.Conn
	r      *bufio.Reader
	nextID int
}

func (l *ldapsClient) msgID() int {
	l.nextID++
	return l.nextID
}

func (l *ldapsClient) close() {
	if l.conn == nil {
		return
	}
	// Best-effort UnbindRequest (APPLICATION 2 = 0x42, len 0)
	unbind := berSequence(berInt(l.msgID()), berTag(0x42, nil))
	_, _ = l.conn.Write(unbind)
	_ = l.conn.Close()
}

func (l *ldapsClient) bindSimple(bindDN, password string) error {
	id := l.msgID()
	bindReq := berTag(0x60, concatBytes(
		berInt(3),                   // LDAP version 3
		berOctetString(bindDN),      // name
		berTag(0x80, []byte(password)), // simple auth [0]
	))
	msg := berSequence(berInt(id), bindReq)
	if _, err := l.conn.Write(msg); err != nil {
		return err
	}

	respID, opTag, opBody, _, err := l.readMessage()
	if err != nil {
		return err
	}
	if respID != id || opTag != 0x61 {
		return fmt.Errorf("unexpected bind response (id=%d tag=0x%02x)", respID, opTag)
	}
	rc, diag, err := parseLDAPResult(opBody)
	if err != nil {
		return err
	}
	if rc != 0 {
		return fmt.Errorf("LDAP bind resultCode=%d (%s)", rc, diag)
	}
	return nil
}

// countSearch executes a paged subtree LDAP search requesting zero attributes ("1.1")
// and counts SearchResultEntry messages strictly in RAM without retaining any DN or PII.
func (l *ldapsClient) countSearch(baseDN string, filterBER []byte) (int, error) {
	total := 0
	var cookie []byte
	const maxPages = 500

	for page := 0; page < maxPages; page++ {
		id := l.msgID()
		searchReq := berTag(0x63, concatBytes(
			berOctetString(baseDN),
			berEnum(2),           // wholeSubtree
			berEnum(0),           // neverDerefAliases
			berInt(0),            // sizeLimit (0 = server default)
			berInt(30),           // timeLimit (30s)
			berBool(true),        // typesOnly = true (never return values)
			filterBER,            // encoded LDAP filter
			berSequence(berOctetString("1.1")), // RFC 4511 "1.1" = request ZERO attributes
		))

		// Simple Paged Results Control (RFC 2696)
		pagedCtrlVal := berSequence(berInt(ldapPageSize), berOctetStringBytes(cookie))
		pagedCtrl := berSequence(
			berOctetString(ldapOIDPagedResults),
			berBool(false),
			berOctetStringBytes(pagedCtrlVal),
		)
		controls := berTag(0xA0, pagedCtrl)

		msg := berSequence(berInt(id), searchReq, controls)
		if _, err := l.conn.Write(msg); err != nil {
			return 0, err
		}

		var nextCookie []byte
		for {
			respID, opTag, opBody, respControls, err := l.readMessage()
			if err != nil {
				return 0, err
			}
			if respID != id {
				continue
			}
			switch opTag {
			case 0x64: // SearchResultEntry — increment count only; discard entry payload
				total++
			case 0x73: // SearchResultReference — ignore referral
				continue
			case 0x65: // SearchResultDone
				rc, diag, err := parseLDAPResult(opBody)
				if err != nil {
					return 0, err
				}
				if rc != 0 {
					return 0, fmt.Errorf("LDAP search resultCode=%d (%s)", rc, diag)
				}
				nextCookie = extractPagedCookie(respControls)
				goto pageDone
			default:
				return 0, fmt.Errorf("unexpected LDAP search tag 0x%02x", opTag)
			}
		}

	pageDone:
		if len(nextCookie) == 0 {
			break
		}
		cookie = nextCookie
	}

	return total, nil
}

func (l *ldapsClient) readMessage() (msgID int, opTag byte, opBody []byte, controls []byte, err error) {
	tag, body, err := readBERElement(l.r)
	if err != nil {
		return 0, 0, nil, nil, err
	}
	if tag != 0x30 {
		return 0, 0, nil, nil, fmt.Errorf("expected LDAPMessage SEQUENCE (0x30), got 0x%02x", tag)
	}
	// Element 1: messageID (INTEGER)
	t1, b1, rest, err := decodeBERElement(body)
	if err != nil || t1 != 0x02 {
		return 0, 0, nil, nil, fmt.Errorf("invalid LDAP messageID")
	}
	msgID = decodeBERInt(b1)

	// Element 2: protocolOp
	t2, b2, rest, err := decodeBERElement(rest)
	if err != nil {
		return 0, 0, nil, nil, fmt.Errorf("invalid LDAP protocolOp: %w", err)
	}
	opTag = t2
	opBody = b2

	// Optional Element 3: controls [0] (0xA0)
	if len(rest) > 0 {
		t3, b3, _, err := decodeBERElement(rest)
		if err == nil && t3 == 0xA0 {
			controls = b3
		}
	}
	return msgID, opTag, opBody, controls, nil
}

func parseLDAPResult(body []byte) (int, string, error) {
	t1, b1, rest, err := decodeBERElement(body)
	if err != nil || t1 != 0x0A {
		return -1, "", fmt.Errorf("missing LDAPResult resultCode")
	}
	rc := decodeBERInt(b1)
	// matchedDN (OCTET STRING)
	_, _, rest, err = decodeBERElement(rest)
	if err != nil {
		return rc, "", nil
	}
	// diagnosticMessage (OCTET STRING)
	_, b3, _, err := decodeBERElement(rest)
	if err != nil {
		return rc, "", nil
	}
	return rc, string(b3), nil
}

func extractPagedCookie(controls []byte) []byte {
	rest := controls
	for len(rest) > 0 {
		t, ctrlBody, next, err := decodeBERElement(rest)
		if err != nil {
			break
		}
		rest = next
		if t != 0x30 {
			continue
		}
		// controlType (OCTET STRING)
		tOID, bOID, cRest, err := decodeBERElement(ctrlBody)
		if err != nil || tOID != 0x04 || string(bOID) != ldapOIDPagedResults {
			continue
		}
		// optional criticality (BOOLEAN) followed by controlValue (OCTET STRING)
		for len(cRest) > 0 {
			ct, cb, cn, err := decodeBERElement(cRest)
			if err != nil {
				break
			}
			cRest = cn
			if ct == 0x04 {
				// controlValue is SEQUENCE { size INTEGER, cookie OCTET STRING }
				seqT, seqB, _, err := decodeBERElement(cb)
				if err != nil || seqT != 0x30 {
					return nil
				}
				_, _, sRest, err := decodeBERElement(seqB) // size
				if err != nil {
					return nil
				}
				ckT, ckB, _, err := decodeBERElement(sRest) // cookie
				if err != nil || ckT != 0x04 {
					return nil
				}
				return ckB
			}
		}
	}
	return nil
}

// --- Pure Go BER Encoding / Decoding Helpers ---

func berLength(n int) []byte {
	if n < 128 {
		return []byte{byte(n)}
	}
	var tmp [8]byte
	i := len(tmp)
	for v := n; v > 0; v >>= 8 {
		i--
		tmp[i] = byte(v & 0xff)
	}
	numBytes := len(tmp) - i
	out := make([]byte, 1+numBytes)
	out[0] = byte(0x80 | numBytes)
	copy(out[1:], tmp[i:])
	return out
}

func berTag(tag byte, content []byte) []byte {
	lb := berLength(len(content))
	out := make([]byte, 0, 1+len(lb)+len(content))
	out = append(out, tag)
	out = append(out, lb...)
	out = append(out, content...)
	return out
}

func concatBytes(parts ...[]byte) []byte {
	n := 0
	for _, p := range parts {
		n += len(p)
	}
	out := make([]byte, 0, n)
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

func berSequence(items ...[]byte) []byte {
	return berTag(0x30, concatBytes(items...))
}

func berInt(v int) []byte {
	if v == 0 {
		return berTag(0x02, []byte{0})
	}
	var buf []byte
	for x := v; x > 0; x >>= 8 {
		buf = append([]byte{byte(x & 0xff)}, buf...)
	}
	if buf[0]&0x80 != 0 {
		buf = append([]byte{0x00}, buf...)
	}
	return berTag(0x02, buf)
}

func berEnum(v int) []byte {
	return berTag(0x0A, []byte{byte(v)})
}

func berBool(b bool) []byte {
	if b {
		return berTag(0x01, []byte{0xFF})
	}
	return berTag(0x01, []byte{0x00})
}

func berOctetString(s string) []byte {
	return berTag(0x04, []byte(s))
}

func berOctetStringBytes(b []byte) []byte {
	return berTag(0x04, b)
}

func berAnd(filters ...[]byte) []byte {
	return berTag(0xA0, concatBytes(filters...))
}

func berNot(filter []byte) []byte {
	return berTag(0xA2, filter)
}

func berEquality(attr, val string) []byte {
	return berTag(0xA3, concatBytes(berOctetString(attr), berOctetString(val)))
}

func berSubstringsAny(attr, substr string) []byte {
	return berTag(0xA4, concatBytes(
		berOctetString(attr),
		berSequence(berTag(0x81, []byte(substr))), // any [1]
	))
}

func berGreaterOrEqual(attr, val string) []byte {
	return berTag(0xA5, concatBytes(berOctetString(attr), berOctetString(val)))
}

func berExtensibleMatch(matchingRuleOID, attr, val string) []byte {
	// MatchingRuleAssertion [9] = 0xA9: matchingRule [1]=0x81, type [2]=0x82, matchValue [3]=0x83
	return berTag(0xA9, concatBytes(
		berTag(0x81, []byte(matchingRuleOID)),
		berTag(0x82, []byte(attr)),
		berTag(0x83, []byte(val)),
	))
}

func readBERElement(r *bufio.Reader) (byte, []byte, error) {
	tag, err := r.ReadByte()
	if err != nil {
		return 0, nil, err
	}
	lb, err := r.ReadByte()
	if err != nil {
		return 0, nil, err
	}
	var length int
	if lb < 0x80 {
		length = int(lb)
	} else {
		numBytes := int(lb & 0x7f)
		if numBytes == 0 || numBytes > 4 {
			return 0, nil, fmt.Errorf("unsupported BER length encoding (0x%02x)", lb)
		}
		for i := 0; i < numBytes; i++ {
			b, err := r.ReadByte()
			if err != nil {
				return 0, nil, err
			}
			length = (length << 8) | int(b)
		}
	}
	if length < 0 || length > 16<<20 {
		return 0, nil, fmt.Errorf("BER payload length out of bounds: %d", length)
	}
	body := make([]byte, length)
	if _, err := io.ReadFull(r, body); err != nil {
		return 0, nil, err
	}
	return tag, body, nil
}

func decodeBERElement(data []byte) (tag byte, body []byte, rest []byte, err error) {
	if len(data) < 2 {
		return 0, nil, nil, io.ErrUnexpectedEOF
	}
	tag = data[0]
	lb := data[1]
	offset := 2
	var length int
	if lb < 0x80 {
		length = int(lb)
	} else {
		numBytes := int(lb & 0x7f)
		if numBytes == 0 || numBytes > 4 || len(data) < offset+numBytes {
			return 0, nil, nil, errors.New("invalid BER length")
		}
		for i := 0; i < numBytes; i++ {
			length = (length << 8) | int(data[offset+i])
		}
		offset += numBytes
	}
	if len(data) < offset+length {
		return 0, nil, nil, io.ErrUnexpectedEOF
	}
	return tag, data[offset : offset+length], data[offset+length:], nil
}

func decodeBERInt(b []byte) int {
	v := 0
	for _, x := range b {
		v = (v << 8) | int(x)
	}
	return v
}
