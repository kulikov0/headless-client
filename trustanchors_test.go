package headless

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"math/big"
	"net"
	"net/http"
	"path/filepath"
	"strings"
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

var verificationFields = map[string]bool{"InsecureSkipVerify": true, "VerifyConnection": true}

func verifierBypasses(fileSet *token.FileSet, file *ast.File) []string {
	names := map[string]bool{}
	for _, spec := range file.Imports {
		if spec.Path.Value == `"github.com/refraction-networking/utls"` {
			name := "tls"
			if spec.Name != nil {
				name = spec.Name.Name
			}
			names[name] = true
		}
	}
	var found []string
	for _, declaration := range file.Decls {
		if function, ok := declaration.(*ast.FuncDecl); ok && function.Name.Name == "chromeTLSConfig" {
			continue
		}
		var parents []ast.Node
		ast.Inspect(declaration, func(node ast.Node) bool {
			if node == nil {
				parents = parents[:len(parents)-1]
				return true
			}
			var parent ast.Node
			if len(parents) > 0 {
				parent = parents[len(parents)-1]
			}
			_, pointer := parent.(*ast.StarExpr)
			switch typed := node.(type) {
			case *ast.SelectorExpr:
				if pkg, ok := typed.X.(*ast.Ident); ok && names[pkg.Name] && typed.Sel.Name == "Config" && !pointer {
					found = append(found, fileSet.Position(typed.Pos()).String())
				}
				if verificationFields[typed.Sel.Name] && written(typed, parent) {
					found = append(found, fileSet.Position(typed.Pos()).String())
				}
			case *ast.Ident:
				selector, field := parent.(*ast.SelectorExpr)
				if names["."] && typed.Name == "Config" && !pointer && !(field && selector.Sel == typed) {
					found = append(found, fileSet.Position(typed.Pos()).String())
				}
			case *ast.KeyValueExpr:
				if key, ok := typed.Key.(*ast.Ident); ok && verificationFields[key.Name] {
					found = append(found, fileSet.Position(typed.Pos()).String())
				}
			}
			parents = append(parents, node)
			return true
		})
	}

	return found
}

func written(selector *ast.SelectorExpr, parent ast.Node) bool {
	switch typed := parent.(type) {
	case *ast.AssignStmt:
		for _, target := range typed.Lhs {
			if target == selector {
				return true
			}
		}
	case *ast.UnaryExpr:
		return typed.Op == token.AND
	}

	return false
}

func TestClientTLSConfigsComeFromOneConstructor(t *testing.T) {
	probes := map[string]bool{
		`var _ = &utls.Config{}`:   true,
		`var _ = new(utls.Config)`: true,
		`var _ = func() *utls.Config { var c utls.Config; return &c }()`:                       true,
		`var _ = func(c *utls.Config) *utls.Config { return c }(nil)`:                          false,
		`func f(c *utls.Config) { c.VerifyConnection = nil }`:                                  true,
		`func f(c *utls.Config) { c.InsecureSkipVerify = true }`:                               true,
		`func f(c *utls.Config) any { return &c.VerifyConnection }`:                            true,
		`func f(c *utls.Config) bool { return c.InsecureSkipVerify }`:                          false,
		`func f(o struct{ InsecureSkipVerify bool }) { o.InsecureSkipVerify = true }`:          true,
		`var _ = struct{ InsecureSkipVerify bool }{InsecureSkipVerify: true}`:                  true,
		`type options struct{ InsecureSkipVerify bool }; var _ = options{}.InsecureSkipVerify`: false,
	}
	imports := []struct{ specs, name string }{
		{`utls "github.com/refraction-networking/utls"`, "utls."},
		{`tls "github.com/refraction-networking/utls"`, "tls."},
		{`"github.com/refraction-networking/utls"`, "tls."},
		{`utls "github.com/refraction-networking/utls"; tls "github.com/refraction-networking/utls"`, "tls."},
		{`utls "github.com/refraction-networking/utls"; _ "github.com/refraction-networking/utls"`, "utls."},
		{`. "github.com/refraction-networking/utls"`, ""},
	}
	for body, flagged := range probes {
		for _, imported := range imports {
			source := "package p\nimport (" + imported.specs + ")\n" + strings.ReplaceAll(body, "utls.", imported.name)
			fileSet := token.NewFileSet()
			file, err := parser.ParseFile(fileSet, "probe.go", source, 0)
			if err != nil {
				t.Fatal(err)
			}
			if got := len(verifierBypasses(fileSet, file)) > 0; got != flagged {
				t.Fatalf("the guard flags %v for %q, want %v", got, source, flagged)
			}
		}
	}

	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fileSet := token.NewFileSet()
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fileSet, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		if found := verifierBypasses(fileSet, file); len(found) > 0 {
			t.Fatalf("%s makes a utls.Config or writes its verification outside chromeTLSConfig, so that dial path may skip the trust anchor verifier", found[0])
		}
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
