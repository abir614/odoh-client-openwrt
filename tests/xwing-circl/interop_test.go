package xwinginterop

import (
	"bytes"
	"encoding/hex"
	"testing"

	"github.com/cloudflare/circl/hpke"
)

func decodeHex(t *testing.T, value string) []byte {
	t.Helper()
	out, err := hex.DecodeString(value)
	if err != nil {
		t.Fatalf("invalid test vector hex: %v", err)
	}
	return out
}

// This independently checks the HPKE-PQ-05 Appendix A.5 X-Wing vector
// using Cloudflare CIRCL rather than the Rust hpke crate used by the client.
func TestHPKEPQ05XWingAppendixA5(t *testing.T) {
	ikmR := decodeHex(t, "c8575d137deab99ac98fb0873048c83c3a1f47ef5b409f609c0ca652f58c83e0")
	ikmE := decodeHex(t, "c82228383c9fb887f7d8b332c28262024eda5b6b0ecd2325fe662daffc0594fad4990e7c8d13812137d06ba7017453de675ab0388d418853617f3ca58cc5daf3")
	info := decodeHex(t, "34663634363532303666366532303631323034373732363536333639363136653230353537323665")
	plaintext := decodeHex(t, "34323635363137353734373932303639373332303734373237353734363832633230373437323735373436383230363236353631373537343739")
	aad := decodeHex(t, "436f756e742d30")
	expectedCiphertext := decodeHex(t, "a4ab74475a498ed725f685421f67c09a4783fe76f67bd251e1e73db8eb1452dfad4df3c6453f7edecc7bb055dde561e2efd54d73a3d4f1f2f02eac90ba1e9b84ded66d43aee6393524db")
	exportContext := decodeHex(t, "70736575646f72616e646f6d30")
	expectedExporter := decodeHex(t, "14b64c194571a8e6fc16cb4d22754c79391081174b6001cd8050142f928defbb")

	kemID := hpke.KEM_XWING
	publicKey, privateKey := kemID.Scheme().DeriveKeyPair(ikmR)
	suite := hpke.NewSuite(kemID, hpke.KDF_HKDF_SHA256, hpke.AEAD_ChaCha20Poly1305)

	receiver, err := suite.NewReceiver(privateKey, info)
	if err != nil {
		t.Fatalf("CIRCL receiver setup failed: %v", err)
	}
	sender, err := suite.NewSender(publicKey, info)
	if err != nil {
		t.Fatalf("CIRCL sender setup failed: %v", err)
	}
	enc, sealer, err := sender.Setup(bytes.NewReader(ikmE))
	if err != nil {
		t.Fatalf("CIRCL deterministic encapsulation failed: %v", err)
	}
	if len(enc) != 1120 {
		t.Fatalf("encapsulated key length = %d, want 1120", len(enc))
	}

	ciphertext, err := sealer.Seal(plaintext, aad)
	if err != nil {
		t.Fatalf("CIRCL seal failed: %v", err)
	}
	if !bytes.Equal(ciphertext, expectedCiphertext) {
		t.Fatalf("CIRCL ciphertext does not match HPKE-PQ-05 A.5 vector: got %x", ciphertext)
	}
	if got := sealer.Export(exportContext, 32); !bytes.Equal(got, expectedExporter) {
		t.Fatalf("CIRCL sender exporter does not match HPKE-PQ-05 A.5 vector: got %x", got)
	}

	opener, err := receiver.Setup(enc)
	if err != nil {
		t.Fatalf("CIRCL receiver decapsulation failed: %v", err)
	}
	opened, err := opener.Open(ciphertext, aad)
	if err != nil {
		t.Fatalf("CIRCL open failed: %v", err)
	}
	if !bytes.Equal(opened, plaintext) {
		t.Fatalf("CIRCL opened plaintext mismatch: got %x", opened)
	}
	if got := opener.Export(exportContext, 32); !bytes.Equal(got, expectedExporter) {
		t.Fatalf("CIRCL receiver exporter does not match HPKE-PQ-05 A.5 vector: got %x", got)
	}
}
