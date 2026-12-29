package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"errors"
	"strconv"
	"testing"
)

func readVarint(data []byte, offset int) (uint64, int) {
	var value uint64
	var shift uint
	for {
		b := data[offset]
		offset++
		value |= uint64(b&0x7f) << shift
		if b&0x80 == 0 {
			return value, offset
		}
		shift += 7
	}
}

type testField struct {
	number  uint64
	wire    uint64
	value   uint64
	payload []byte
}

func parseFields(t *testing.T, data []byte) []testField {
	t.Helper()
	var fields []testField
	offset := 0
	for offset < len(data) {
		key, next := readVarint(data, offset)
		offset = next
		field := testField{number: key >> 3, wire: key & 7}
		switch field.wire {
		case 0:
			value, next := readVarint(data, offset)
			field.value = value
			offset = next
		case 2:
			length, next := readVarint(data, offset)
			offset = next
			end := offset + int(length)
			if end > len(data) {
				t.Fatalf("field %d length out of range", field.number)
			}
			field.payload = data[offset:end]
			offset = end
		default:
			t.Fatalf("unexpected wire type %d", field.wire)
		}
		fields = append(fields, field)
	}
	return fields
}

func TestCompleteRequestVectors(t *testing.T) {
	cases := []struct {
		identifier []byte
		day        int32
		salt       uint32
	}{
		{[]byte("com.google.android.youtube"), 20807, 1700752},
		{[]byte("abc"), -5, 19470833},
		{[]byte{}, 0, 17075856},
		{bytes.Repeat([]byte("x"), 300), 1000000, 13193421},
		{[]byte("test-identifier"), -2147483648, 34340875},
	}
	for _, tc := range cases {
		body := []byte(`{"day":1}`)
		result, err := CompleteRequest(body, tc.identifier, tc.day)
		if err != nil {
			t.Fatalf("CompleteRequest(%d bytes, %d): %v", len(tc.identifier), tc.day, err)
		}
		want := `{"day":1,"salt":` + strconv.FormatUint(uint64(tc.salt), 10) + `}`
		if string(result) != want {
			t.Fatalf("CompleteRequest(%d bytes, %d) = %s, want %s", len(tc.identifier), tc.day, result, want)
		}
	}
}

func TestCompleteRequestErrors(t *testing.T) {
	if _, err := CompleteRequest(nil, []byte("x"), 1); !errors.Is(err, ErrNullBody) {
		t.Fatalf("nil body error = %v", err)
	}
	if _, err := CompleteRequest([]byte("{}"), nil, 1); !errors.Is(err, ErrNullIdentifier) {
		t.Fatalf("nil identifier error = %v", err)
	}
	if _, err := CompleteRequest([]byte("{}"), bytes.Repeat([]byte("a"), maxIdentifier+1), 1); !errors.Is(err, ErrBadBody) {
		t.Fatalf("long identifier error = %v", err)
	}
	for _, body := range [][]byte{nil, []byte(""), []byte("{"), []byte("{x"), []byte("x}")} {
		if body == nil {
			continue
		}
		if _, err := CompleteRequest(body, []byte("x"), 1); !errors.Is(err, ErrBadBody) {
			t.Fatalf("body %q error = %v", body, err)
		}
	}
}

func TestMintPoToken(t *testing.T) {
	expectedLengths := map[int]int{
		0:    243,
		3:    248,
		32:   277,
		1024: 1270,
		1025: 1270,
	}
	inputs := map[int][]byte{
		0:    {},
		3:    {1, 2, 3},
		32:   bytes.Repeat([]byte{0}, 32),
		1024: bytes.Repeat([]byte("A"), 1024),
		1025: bytes.Repeat([]byte("B"), 1025),
	}
	for length, input := range inputs {
		token, err := MintPoToken(input)
		if err != nil {
			t.Fatalf("MintPoToken(%d): %v", length, err)
		}
		if len(token) != expectedLengths[length] {
			t.Fatalf("MintPoToken(%d) length = %d, want %d", length, len(token), expectedLengths[length])
		}
		outer := parseFields(t, token)
		if len(outer) != 1 || outer[0].number != 1 {
			t.Fatalf("MintPoToken(%d) outer fields = %+v", length, outer)
		}
		inner := parseFields(t, outer[0].payload)
		if len(inner) != 2 || inner[0].number != 1 || inner[1].number != 2 {
			t.Fatalf("MintPoToken(%d) inner fields = %+v", length, inner)
		}
		if !bytes.Equal(inner[1].payload, tokenDataValue) {
			t.Fatalf("MintPoToken(%d) tokenData mismatch", length)
		}
		encrypted := inner[0].payload
		if len(encrypted) < 17 || encrypted[0] != 1 {
			t.Fatalf("MintPoToken(%d) encrypted header invalid", length)
		}
		wantKeyID := []byte{0x7a, 0x64, 0xe6, 0xed}
		if !bytes.Equal(encrypted[1:5], wantKeyID) {
			t.Fatalf("MintPoToken(%d) key id mismatch", length)
		}
		iv := encrypted[5:17]
		ciphertext := encrypted[17:]
		block, err := aes.NewCipher(aesKeyValue)
		if err != nil {
			t.Fatal(err)
		}
		gcm, err := cipher.NewGCM(block)
		if err != nil {
			t.Fatal(err)
		}
		plaintext, err := gcm.Open(nil, iv, ciphertext, nil)
		if err != nil {
			t.Fatalf("MintPoToken(%d) decrypt: %v", length, err)
		}
		fields := parseFields(t, plaintext)
		found := map[uint64][]byte{}
		for _, field := range fields {
			found[field.number] = field.payload
		}
		if len(found[2]) != min(length, maxInputData) {
			t.Fatalf("MintPoToken(%d) field 2 length = %d", length, len(found[2]))
		}
		if length == 0 && len(found[2]) != 0 {
			t.Fatalf("MintPoToken(0) field 2 should be omitted")
		}
		if length > 0 && !bytes.Equal(found[2], input[:min(length, maxInputData)]) {
			t.Fatalf("MintPoToken(%d) field 2 mismatch", length)
		}
		if string(found[3]) != packageName {
			t.Fatalf("MintPoToken(%d) package mismatch", length)
		}
		if !bytes.Equal(found[4], descriptorValue) {
			t.Fatalf("MintPoToken(%d) descriptor mismatch", length)
		}
		if !bytes.Equal(found[5], challengeValue) {
			t.Fatalf("MintPoToken(%d) challenge mismatch", length)
		}
	}
	if _, err := MintPoToken(nil); !errors.Is(err, ErrNullIdentifier) {
		t.Fatalf("nil input error = %v", err)
	}
}
