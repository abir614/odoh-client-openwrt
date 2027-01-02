package main

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"os"
	"strings"

	"crypto/hpke"
)

const (
	ikmRHex = "c8575d137deab99ac98fb0873048c83c3a1f47ef5b409f609c0ca652f58c83e0"
	infoHex = "34663634363532303666366532303631323034373732363536333639363136653230353537323665"
	plainHex = "34323635363137353734373932303639373332303734373237353734363832633230373437323735373436383230363236353631373537343739"
	aadHex = "436f756e742d30"
	exporterContext = "pseudorandom0"
)

func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil { panic(err) }
	return b
}

func emit(kv map[string][]byte) {
	for _, key := range []string{"sk", "pk", "enc", "ciphertext", "plaintext", "exporter"} {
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
		if !ok { panic("invalid input record") }
		decoded, err := hex.DecodeString(value)
		if err != nil { panic(err) }
		values[key] = decoded
	}
	if err := scanner.Err(); err != nil { panic(err) }
	return values
}

func main() {
	if len(os.Args) != 2 { panic("usage: go run . sender|receiver") }
	kem := hpke.MLKEM768X25519()
	kdf := hpke.HKDFSHA256()
	aead := hpke.ChaCha20Poly1305()
	info := mustHex(infoHex)

	switch os.Args[1] {
	case "sender":
		sk, err := kem.DeriveKeyPair(mustHex(ikmRHex))
		if err != nil { panic(err) }
		enc, sender, err := hpke.NewSender(sk.PublicKey(), kdf, aead, info)
		if err != nil { panic(err) }
		ciphertext, err := sender.Seal(mustHex(aadHex), mustHex(plainHex))
		if err != nil { panic(err) }
		exported, err := sender.Export(exporterContext, 32)
		if err != nil { panic(err) }
		skBytes, err := sk.Bytes()
		if err != nil { panic(err) }
		emit(map[string][]byte{
			"sk": skBytes,
			"pk": sk.PublicKey().Bytes(),
			"enc": enc,
			"ciphertext": ciphertext,
			"exporter": exported,
		})
	case "receiver":
		input := readInput()
		sk, err := kem.NewPrivateKey(input["sk"])
		if err != nil { panic(err) }
		recipient, err := hpke.NewRecipient(input["enc"], sk, kdf, aead, info)
		if err != nil { panic(err) }
		plaintext, err := recipient.Open(mustHex(aadHex), input["ciphertext"])
		if err != nil { panic(err) }
		exported, err := recipient.Export(exporterContext, 32)
		if err != nil { panic(err) }
		emit(map[string][]byte{"plaintext": plaintext, "exporter": exported})
	default:
		panic("unknown mode")
	}
}
