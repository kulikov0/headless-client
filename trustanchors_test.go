package headless

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"net/http"
	"testing"
	"time"

	utls "github.com/refraction-networking/utls"
)

func issue(t *testing.T, template, parent *x509.Certificate, key, parentKey *ecdsa.PrivateKey) *x509.Certificate {
	t.Helper()
	der, err := x509.CreateCertificate(rand.Reader, template, parent, &key.PublicKey, parentKey)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}

	return certificate
}

func testChain(t *testing.T) (root, intermediate, leaf *x509.Certificate) {
	t.Helper()
	key := func() *ecdsa.PrivateKey {
		generated, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return generated
	}
	rootKey, intermediateKey, leafKey := key(), key(), key()
	authority := func(serial int64, name string) *x509.Certificate {
		return &x509.Certificate{
			SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
			IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
		}
	}
	root = issue(t, authority(1, "test root"), authority(1, "test root"), rootKey, rootKey)
	intermediate = issue(t, authority(2, "test intermediate"), root, intermediateKey, rootKey)
	leaf = issue(t, &x509.Certificate{
		SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "www.example.com"}, DNSNames: []string{"www.example.com"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, intermediate, leafKey, intermediateKey)

	return root, intermediate, leaf
}

func TestALeafAloneVerifiesWhenItsIssuerIsATrustAnchor(t *testing.T) {
	root, intermediate, leaf := testChain(t)
	roots := x509.NewCertPool()
	roots.AddCert(root)
	saved := chromeTrustAnchorPool
	defer func() { chromeTrustAnchorPool = saved }()

	chromeTrustAnchorPool = x509.NewCertPool()
	state := utls.ConnectionState{ServerName: "www.example.com", PeerCertificates: []*x509.Certificate{leaf}}
	if err := verifyWithTrustAnchors(state, roots); err == nil {
		t.Fatal("a leaf without its issuer verified although no trust anchor holds the issuer")
	}

	chromeTrustAnchorPool = x509.NewCertPool()
	chromeTrustAnchorPool.AddCert(intermediate)
	if err := verifyWithTrustAnchors(state, roots); err != nil {
		t.Fatalf("a server that matched an advertised anchor sends the leaf alone, as Google does over QUIC: %v", err)
	}

	state.ServerName = "other.example.com"
	if err := verifyWithTrustAnchors(state, roots); err == nil {
		t.Fatal("a certificate for another host verified")
	}

	chromeTrustAnchorPool = x509.NewCertPool()
	chromeTrustAnchorPool.AddCert(root)
	chromeTrustAnchorPool.AddCert(intermediate)
	state.ServerName = "www.example.com"
	if err := verifyWithTrustAnchors(state, x509.NewCertPool()); err == nil {
		t.Fatal("an anchor alone made a chain verify; anchors are intermediates, the root must be trusted by the caller")
	}
}

func TestInsecureSkipVerifyLeavesVerificationOff(t *testing.T) {
	if chromeTLSConfig("www.example.com", true, nil).VerifyConnection != nil {
		t.Fatal("InsecureSkipVerify still installed a verifier")
	}
	if tlsConfig, _ := ChromeWindows.QUICConfig(QUICOptions{InsecureSkipVerify: true}); tlsConfig.VerifyConnection != nil {
		t.Fatal("QUICConfig with InsecureSkipVerify still installed a verifier")
	}
}

func TestQUICConfigVerifiesALeafAgainstTheTrustAnchors(t *testing.T) {
	root, intermediate, leaf := testChain(t)
	saved := chromeTrustAnchorPool
	defer func() { chromeTrustAnchorPool = saved }()
	chromeTrustAnchorPool = x509.NewCertPool()
	chromeTrustAnchorPool.AddCert(intermediate)

	tlsConfig, _ := ChromeWindows.QUICConfig(QUICOptions{ServerName: "www.example.com"})
	if !tlsConfig.InsecureSkipVerify || tlsConfig.VerifyConnection == nil {
		t.Fatal("QUICConfig does not route verification through the trust anchors; Google's leaf-only QUIC chain then fails")
	}
	tlsConfig.RootCAs = x509.NewCertPool()
	tlsConfig.RootCAs.AddCert(root)
	state := utls.ConnectionState{ServerName: "www.example.com", PeerCertificates: []*x509.Certificate{leaf}}
	if err := tlsConfig.VerifyConnection(state); err != nil {
		t.Fatalf("the QUIC config rejected a leaf whose issuer is a trust anchor: %v", err)
	}
	tlsConfig.RootCAs = x509.NewCertPool()
	if err := tlsConfig.VerifyConnection(state); err == nil {
		t.Fatal("the QUIC config accepted a chain that ends at no trusted root")
	}
}

func TestTCPDialsRejectAnUntrustedCertificate(t *testing.T) {
	address, _ := countingTLSServer(t, false, func(http.ResponseWriter, *http.Request) {})
	dials := map[string]func(TLSOptions) error{
		"Transport": func(options TLSOptions) error {
			response, err := (&http.Client{Transport: ChromeWindows.Transport(options)}).Get("https://example.com/")
			if err == nil {
				response.Body.Close()
			}
			return err
		},
		"WebSocketDialer": func(options TLSOptions) error {
			connection, err := ChromeWindows.WebSocketDialer(options).NetDialTLSContext(context.Background(), "tcp", "example.com:443")
			if err == nil {
				connection.Close()
			}
			return err
		},
	}
	for name, dial := range dials {
		options := TLSOptions{DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, address)
		}}
		var unknown x509.UnknownAuthorityError
		if err := dial(options); !errors.As(err, &unknown) {
			t.Fatalf("%s took a self-signed certificate without InsecureSkipVerify: %v", name, err)
		}
		options.InsecureSkipVerify = true
		if err := dial(options); err != nil {
			t.Fatalf("%s with InsecureSkipVerify: %v", name, err)
		}
	}
}
