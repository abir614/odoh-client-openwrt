package main

import (
	"bufio"
	"bytes"
	"crypto/hkdf"
	"crypto/hpke"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"

	"golang.org/x/crypto/chacha20poly1305"
)

const (
	ikmRHex       = "c8575d137deab99ac98fb0873048c83c3a1f47ef5b409f609c0ca652f58c83e0"
	infoHex       = "34663634363532303666366532303631323034373732363536333639363136653230353537323665"
	plainHex      = "34323635363137353734373932303639373332303734373237353734363832633230373437323735373436383230363236353631373537343739"
	aadHex        = "436f756e742d30"
	exporterContext = "pseudorandom0"

	odohInfo       = "odoh query"
	odohExporter   = "odoh response"
	odohKeyIDLabel = "odoh key id"
	odohKeyLabel   = "odoh key"
	odohNonceLabel = "odoh nonce"
)

func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

func emit(kv map[string][]byte) {
	for _, key := range []string{"sk", "pk", "enc", "ciphertext", "plaintext", "exporter", "response_wire", "query_dns"} {
		if value, ok := kv[key]; ok {
			fmt.Printf("%s=%s\n", key, hex.EncodeToString(value))
		}
	}
}

func readInput() map[string][]byte {
	values := make(map[string][]byte)
	scanner := bufio.NewScanner(os.Stdin)
	for scanner.Scan() {
		line := scanner.Text()
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			panic("invalid input record")
		}
		decoded, err := hex.DecodeString(value)
		if err != nil {
			panic(err)
		}
		values[key] = decoded
	}
	if err := scanner.Err(); err != nil {
		panic(err)
	}
	return values
}

func appendVec16(out, value []byte) ([]byte, error) {
	if len(value) > 65535 {
		return nil, errors.New("ODoH vector exceeds uint16")
	}
	out = binary.BigEndian.AppendUint16(out, uint16(len(value)))
	out = append(out, value...)
	return out, nil
}

func readVec16(input []byte, offset *int) ([]byte, error) {
	if *offset < 0 || len(input)-*offset < 2 {
		return nil, errors.New("truncated uint16 length")
	}
	n := int(binary.BigEndian.Uint16(input[*offset : *offset+2]))
	*offset += 2
	if n > len(input)-*offset {
		return nil, errors.New("truncated ODoH vector")
	}
	value := input[*offset : *offset+n]
	*offset += n
	return value, nil
}

func odohKeyID(config []byte) ([]byte, error) {
	prk, err := hkdf.Extract(sha256.New, config, nil)
	if err != nil {
		return nil, err
	}
	return hkdf.Expand(sha256.New, prk, odohKeyIDLabel, sha256.Size)
}

func decodeODoHPlaintext(input []byte) ([]byte, error) {
	offset := 0
	dns, err := readVec16(input, &offset)
	if err != nil {
		return nil, err
	}
	if len(dns) == 0 {
		return nil, errors.New("empty DNS message")
	}
	padding, err := readVec16(input, &offset)
	if err != nil {
		return nil, err
	}
	if offset != len(input) {
		return nil, errors.New("trailing bytes in ODoH plaintext")
	}
	for _, b := range padding {
		if b != 0 {
			return nil, errors.New("non-zero ODoH padding")
		}
	}
	return append([]byte(nil), dns...), nil
}

func encodeODoHPlaintext(dns []byte) ([]byte, error) {
	if len(dns) == 0 {
		return nil, errors.New("empty DNS response")
	}
	out, err := appendVec16(nil, dns)
	if err != nil {
		return nil, err
	}
	return appendVec16(out, make([]byte, 7))
}

func odohTarget(input map[string][]byte) (map[string][]byte, error) {
	config := input["config"]
	providedKeyID := input["key_id"]
	request := input["request_wire"]
	respNonce := input["resp_nonce"]
	dnsResponse := input["dns_response"]
	if len(config) == 0 || len(providedKeyID) != sha256.Size || len(request) == 0 ||
		len(respNonce) != 16 || len(dnsResponse) == 0 {
		return nil, errors.New("missing or invalid ODoH test input")
	}

	// Independently parse ODoHConfigContents and enforce this test profile.
	if len(config) < 8 || binary.BigEndian.Uint16(config[0:2]) != 0x647a ||
		binary.BigEndian.Uint16(config[2:4]) != 0x0001 ||
		binary.BigEndian.Uint16(config[4:6]) != 0x0003 {
		return nil, errors.New("unexpected ODoH HPKE profile")
	}
	configOffset := 6
	configPublicKey, err := readVec16(config, &configOffset)
	if err != nil || configOffset != len(config) {
		return nil, errors.New("malformed ODoH config contents")
	}
	computedKeyID, err := odohKeyID(config)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(computedKeyID, providedKeyID) {
		return nil, errors.New("ODoH key ID mismatch")
	}

	kem := hpke.MLKEM768X25519()
	kdf := hpke.HKDFSHA256()
	aead := hpke.ChaCha20Poly1305()
	privateKey, err := kem.DeriveKeyPair(mustHex(ikmRHex))
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(privateKey.PublicKey().Bytes(), configPublicKey) {
		return nil, errors.New("ODoH config public key does not match target key")
	}

	// Parse the RFC 9230 query message: type || key_id<2> || encrypted_message<2>.
	if request[0] != 0x01 {
		return nil, errors.New("unexpected ODoH query message type")
	}
	offset := 1
	queryKeyID, err := readVec16(request, &offset)
	if err != nil {
		return nil, err
	}
	encryptedMessage, err := readVec16(request, &offset)
	if err != nil || offset != len(request) {
		return nil, errors.New("malformed ODoH encrypted query")
	}
	if !bytes.Equal(queryKeyID, computedKeyID) {
		return nil, errors.New("query key ID mismatch")
	}
	const encLen = 1120
	if len(encryptedMessage) <= encLen {
		return nil, errors.New("ODoH encrypted query is too short")
	}
	queryAAD, _ := appendVec16([]byte{0x01}, computedKeyID)
	recipient, err := hpke.NewRecipient(encryptedMessage[:encLen], privateKey, kdf, aead, []byte(odohInfo))
	if err != nil {
		return nil, err
	}
	queryPlaintext, err := recipient.Open(queryAAD, encryptedMessage[encLen:])
	if err != nil {
		return nil, err
	}
	queryDNS, err := decodeODoHPlaintext(queryPlaintext)
	if err != nil {
		return nil, err
	}
	exporterSecret, err := recipient.Export(odohExporter, chacha20poly1305.KeySize)
	if err != nil {
		return nil, err
	}

	// RFC 9230 response key schedule: HKDF-Extract(query || nonce<2>, exporter).
	saltInput, err := appendVec16(append([]byte(nil), queryPlaintext...), respNonce)
	if err != nil {
		return nil, err
	}
	prk, err := hkdf.Extract(sha256.New, exporterSecret, saltInput)
	if err != nil {
		return nil, err
	}
	responseKey, err := hkdf.Expand(sha256.New, prk, odohKeyLabel, chacha20poly1305.KeySize)
	if err != nil {
		return nil, err
	}
	responseNonce, err := hkdf.Expand(sha256.New, prk, odohNonceLabel, chacha20poly1305.NonceSize)
	if err != nil {
		return nil, err
	}
	responsePlaintext, err := encodeODoHPlaintext(dnsResponse)
	if err != nil {
		return nil, err
	}
	responseAAD, _ := appendVec16([]byte{0x02}, respNonce)
	responseAEAD, err := chacha20poly1305.New(responseKey)
	if err != nil {
		return nil, err
	}
	responseCiphertext := responseAEAD.Seal(nil, responseNonce, responsePlaintext, responseAAD)

	// RFC 9230 response message: type || response_nonce<2> || ciphertext<2>.
	responseWire, err := appendVec16([]byte{0x02}, respNonce)
	if err != nil {
		return nil, err
	}
	responseWire, err = appendVec16(responseWire, responseCiphertext)
	if err != nil {
		return nil, err
	}
	return map[string][]byte{
		"response_wire": responseWire,
		"query_dns":     queryDNS,
	}, nil
}

func main() {
	if len(os.Args) != 2 {
		panic("usage: go run . sender|receiver|odoh-target")
	}
	switch os.Args[1] {
	case "odoh-target":
		output, err := odohTarget(readInput())
		if err != nil {
			panic(err)
		}
		emit(output)
		return
	case "sender", "receiver":
		kem := hpke.MLKEM768X25519()
		kdf := hpke.HKDFSHA256()
		aead := hpke.ChaCha20Poly1305()
		info := mustHex(infoHex)
		switch os.Args[1] {
		case "sender":
			sk, err := kem.DeriveKeyPair(mustHex(ikmRHex))
			if err != nil {
				panic(err)
			}
			enc, sender, err := hpke.NewSender(sk.PublicKey(), kdf, aead, info)
			if err != nil {
				panic(err)
			}
			ciphertext, err := sender.Seal(mustHex(aadHex), mustHex(plainHex))
			if err != nil {
				panic(err)
			}
			exported, err := sender.Export(exporterContext, 32)
			if err != nil {
				panic(err)
			}
			skBytes, err := sk.Bytes()
			if err != nil {
				panic(err)
			}
			emit(map[string][]byte{
				"sk": skBytes, "pk": sk.PublicKey().Bytes(), "enc": enc,
				"ciphertext": ciphertext, "exporter": exported,
			})
		case "receiver":
			input := readInput()
			sk, err := kem.NewPrivateKey(input["sk"])
			if err != nil {
				panic(err)
			}
			recipient, err := hpke.NewRecipient(input["enc"], sk, kdf, aead, info)
			if err != nil {
				panic(err)
			}
			plaintext, err := recipient.Open(mustHex(aadHex), input["ciphertext"])
			if err != nil {
				panic(err)
			}
			exported, err := recipient.Export(exporterContext, 32)
			if err != nil {
				panic(err)
			}
			emit(map[string][]byte{"plaintext": plaintext, "exporter": exported})
		}
	default:
		panic("unknown mode")
	}
}
