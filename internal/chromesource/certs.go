package chromesource

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
	"fmt"
)

const (
	rootStorePath      = "net/data/ssl/chrome_root_store/root_store.textproto"
	rootStoreCertPath  = "net/data/ssl/chrome_root_store/root_store.certs"
	additionalCertPath = "net/data/ssl/chrome_root_store/additional.certs"
	TrustAnchorHeader  = "Trust-Anchor-ID"
)

// TrustAnchorPEM writes the certificate behind every trust anchor ID Chrome
// advertises, in ID order, each block carrying its ID in a TrustAnchorHeader.
func TrustAnchorPEM(source *Source) ([]byte, error) {
	textproto, err := source.Read(Chromium, rootStorePath)
	if err != nil {
		return nil, err
	}
	anchors, err := TrustAnchors(string(textproto))
	if err != nil {
		return nil, err
	}
	certificates := map[string][]byte{}
	for _, path := range []string{rootStoreCertPath, additionalCertPath} {
		data, err := source.Read(Chromium, path)
		if err != nil {
			return nil, err
		}
		for rest := data; ; {
			var block *pem.Block
			block, rest = pem.Decode(rest)
			if block == nil {
				break
			}
			if block.Type != "CERTIFICATE" {
				continue
			}
			sum := sha256.Sum256(block.Bytes)
			certificates[hex.EncodeToString(sum[:])] = block.Bytes
		}
	}
	var out bytes.Buffer
	for _, anchor := range anchors {
		der, ok := certificates[anchor.SHA256]
		if !ok {
			return nil, fmt.Errorf("trust anchor %s: no certificate with SHA-256 %s", RelativeOID(anchor.ID), anchor.SHA256)
		}
		block := &pem.Block{Type: "CERTIFICATE", Headers: map[string]string{TrustAnchorHeader: RelativeOID(anchor.ID)}, Bytes: der}
		if err := pem.Encode(&out, block); err != nil {
			return nil, err
		}
	}

	return out.Bytes(), nil
}
