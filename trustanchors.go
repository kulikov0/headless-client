package headless

import (
	"bytes"
	"crypto/x509"
	_ "embed"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"

	utls "github.com/refraction-networking/utls"
)

const (
	trustAnchorsExtensionID = 0xca34
	trustAnchorHeader       = "Trust-Anchor-ID"
)

type trustAnchor struct {
	id          []byte
	certificate *x509.Certificate
}

//go:embed trustanchors.pem
var trustAnchorsPEM []byte

var chromeTrustAnchors = parseTrustAnchors(trustAnchorsPEM)

var chromeTrustAnchorsBody = func() []byte {
	var list []byte
	for _, anchor := range chromeTrustAnchors {
		list = append(append(list, byte(len(anchor.id))), anchor.id...)
	}

	return append(binary.BigEndian.AppendUint16(nil, uint16(len(list))), list...)
}()

var chromeTrustAnchorPool = func() *x509.CertPool {
	pool := x509.NewCertPool()
	for _, anchor := range chromeTrustAnchors {
		pool.AddCert(anchor.certificate)
	}

	return pool
}()

func parseTrustAnchors(data []byte) []trustAnchor {
	var anchors []trustAnchor
	for rest := data; ; {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		certificate, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			panic("trustanchors.pem: " + err.Error())
		}
		anchors = append(anchors, trustAnchor{id: encodeRelativeOID(block.Headers[trustAnchorHeader]), certificate: certificate})
	}
	slices.SortFunc(anchors, func(a, b trustAnchor) int { return bytes.Compare(a.id, b.id) })

	return anchors
}

func encodeRelativeOID(dotted string) []byte {
	var out []byte
	for _, arc := range strings.Split(dotted, ".") {
		value, err := strconv.ParseUint(arc, 10, 64)
		if err != nil {
			panic("trust anchor id " + dotted + ": " + err.Error())
		}
		chunk := []byte{byte(value & 0x7f)}
		for value >>= 7; value > 0; value >>= 7 {
			chunk = append([]byte{byte(value&0x7f) | 0x80}, chunk...)
		}
		out = append(out, chunk...)
	}

	return out
}

func chromeTrustAnchorsExtension() *utls.GenericExtension {
	return &utls.GenericExtension{Id: trustAnchorsExtensionID, Data: chromeTrustAnchorsBody}
}

func insertBeforeTrailingGREASE(extensions []utls.TLSExtension, extension utls.TLSExtension) []utls.TLSExtension {
	for index := len(extensions) - 1; index >= 0; index-- {
		if _, ok := extensions[index].(*utls.UtlsGREASEExtension); ok {
			return append(extensions[:index], append([]utls.TLSExtension{extension}, extensions[index:]...)...)
		}
	}

	return append(extensions, extension)
}

// A server that matches an advertised trust anchor may omit the certificates
// up to it, so verification needs them; they serve as intermediates and the
// chain still has to end at a root the system trusts.
func verifyWithTrustAnchors(state utls.ConnectionState, roots *x509.CertPool) error {
	// x509 skips the host check for an empty name, and the InsecureSkipVerify
	// this verifier stands behind turns off utls's own demand for one.
	if state.ServerName == "" {
		return errors.New("headless: no server name to verify the certificate against")
	}
	if len(state.PeerCertificates) == 0 {
		return errors.New("headless: the server sent no certificate")
	}
	intermediates := chromeTrustAnchorPool.Clone()
	for _, certificate := range state.PeerCertificates[1:] {
		intermediates.AddCert(certificate)
	}
	_, err := state.PeerCertificates[0].Verify(x509.VerifyOptions{
		DNSName:       state.ServerName,
		Intermediates: intermediates,
		Roots:         roots,
	})

	return err
}

// BoringSSL sends a ticket's age in whole seconds.
func boringSSLTime() time.Time {
	return time.Now().Truncate(time.Second)
}

// RootCAs is read at verification time.
func chromeTLSConfig(serverName string, insecureSkipVerify bool, keyLog io.Writer) *utls.Config {
	config := &utls.Config{ServerName: serverName, KeyLogWriter: keyLog, InsecureSkipVerify: true, Time: boringSSLTime}
	if !insecureSkipVerify {
		config.VerifyConnection = func(state utls.ConnectionState) error {
			// utls leaves an IP address out of the state's ServerName.
			if state.ServerName == "" {
				state.ServerName = config.ServerName
			}
			return verifyWithTrustAnchors(state, config.RootCAs)
		}
	}

	return config
}
