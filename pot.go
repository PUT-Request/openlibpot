package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"math/bits"
	"strconv"
	"sync"
	"sync/atomic"
)

const (
	apiKey         = "Only for official Morphe releases. Use by any other app or service is not permitted."
	packageName    = "com.google.android.youtube"
	morpheChars    = "MORPHE"
	morphePerm     = "MORPHEANDSILCTUY"
	aesKeyID       = uint32(0x7a64e6ed)
	maxIdentifier  = 0x800
	maxInputData   = 0x400
	powStateWords  = 0x102d
	powTableWords  = 4096
	powKeyWords    = 36
	powSeedAOffset = 0x1024
	powSeedBOffset = 0x1028
	powTargetIndex = 0x102c
)

var (
	descriptorValue = mustHex("3d7a1223019aa39d9ea0e3436ab7c0896bfb4fb679f4de5fe7c23f326c8f994a")
	challengeValue  = mustHex("010237fdb624e5545b850bb986fc079e9c0201a3bc885793adb611c0d838942a8beaf5c579a016cf9dd88b0df15d71871c0397abfd931e74180bd8e60f42295c36b4dbfdb81624f92d2394d7207fb97227b6d674b2")
	tokenDataValue  = mustHex("010237fdb687595a87f2f5652435774d257c35c5265ca5d68e40ae00f6246dbe61fb202da8c9ebd8d8cc8843326014c93279193985")
	aesKeyValue     = mustHex("20db76f903ef2745e94f87bc2cffe6db")
)

var (
	ErrNullBody       = errors.New("java.lang.NullPointerException: body")
	ErrNullIdentifier = errors.New("java.lang.NullPointerException: identifier")
	ErrBadBody        = errors.New("java.lang.IllegalArgumentException: body")
)

func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

func rol32(x uint32, n int) uint32 {
	return bits.RotateLeft32(x, n&31)
}

type powState [powStateWords]uint32

func (s *powState) hash(n uint32) uint32 {
	tab := s[0:powTableWords]
	keys := s[0x1000 : 0x1000+powKeyWords]

	A := s[powSeedAOffset+0]
	B := s[powSeedAOffset+1]
	C := s[powSeedAOffset+2]
	D := s[powSeedAOffset+3]
	E := s[powSeedBOffset+0]
	F := s[powSeedBOffset+2]
	m1 := s[powSeedBOffset+1] | 1
	m2 := s[powSeedBOffset+3] | 1

	eax := B + m1*n
	edx := A ^ n
	esi := rol32(n, 16) ^ C
	ecx := D - m2*n

	var ebp, r12, r15 uint32
	for round := uint32(0); round < 36; round++ {
		ebp = ecx
		t := ((ecx >> 9) + edx) & 0xfff
		t = tab[t]
		r15 = keys[round] ^ t
		idx := t >> 29
		if idx > 6 {
			r12 = (esi >> 15) ^ esi
			ecx = (r15 | 1) * r12
		} else {
			switch idx {
			case 0:
				ecx = (r15 | 1) * esi
				eax ^= ecx
				ecx = esi
			case 1:
				eax = rol32(eax+r15, 13) ^ esi
				ecx = esi
			case 2:
				r12 = rol32(edx, 9)
				ecx = r15 & eax
				r12 += ecx
				esi -= r12
				ecx = esi
			case 3:
				ecx = (r15 ^ esi) & 0xfff
				eax += tab[ecx]
				ecx = esi
			case 4:
				ecx = (r15 + esi) & 0xfff
				edx ^= tab[ecx]
				ecx = esi
			case 5:
				esi = rol32(esi, int(eax&31)) ^ r15
				ecx = esi
			case 6:
				r12 = rol32(r15, int(edx&31))
				eax = ^eax
				eax += r12
				ecx = esi
			}
		}
		r12 = edx
		ebp ^= edx
		ebp = rol32(ebp, 11)
		edx = ebp + r15
		esi = (edx >> 7) ^ eax
		eax = rol32(esi, 21) + r12
	}

	eax = rol32(eax, 7)
	edx ^= E
	eax += edx
	ecx ^= F
	ecx += esi
	ecx = rol32(ecx, 19)
	ecx ^= eax
	eax = (ecx >> 15) ^ ecx
	eax *= m1
	ecx = (eax >> 13) ^ eax
	ecx *= m2
	eax = ecx >> 16
	ecx &= 0xffffff
	return ecx ^ eax
}

func (s *powState) solve() uint32 {
	target := s[powTargetIndex]
	var best atomic.Uint32
	best.Store(0xffffffff)

	var wg sync.WaitGroup
	for lane := uint64(0); lane < 4; lane++ {
		wg.Add(1)
		go func(start uint64) {
			defer wg.Done()
			iter := 0
			for n := start; n <= 0x7fffffff; n += 4 {
				if iter&0xff == 0 && uint32(n) >= best.Load() {
					return
				}
				iter++
				if s.hash(uint32(n)) == target {
					for {
						cur := best.Load()
						if uint32(n) >= cur || best.CompareAndSwap(cur, uint32(n)) {
							return
						}
					}
				}
			}
		}(lane)
	}
	wg.Wait()
	return best.Load()
}

func mixByte(S *[8]uint32, W *[32]uint32, p int, b byte) int {
	i := uint32(p)
	x := ((i << 8) | uint32(b)) ^ S[i&7]
	x = rol32(x, int((i&7)+5))
	m := (W[i&31] | 1) * x
	S[i&7] = m
	q := m ^ (S[(i+5)&7] >> 11)
	S[(i+1)&7] += q
	return p + 1
}

func buildPowState(identifier []byte, day int32) *powState {
	wBytes := make([]byte, 128)
	for i := range wBytes {
		wBytes[i] = apiKey[i%len(apiKey)]
	}
	var W [32]uint32
	for i := range W {
		W[i] = binary.LittleEndian.Uint32(wBytes[i*4:])
	}
	var S [8]uint32
	for i := range S {
		S[i] = W[i] ^ rol32(W[i+8], 11) ^ rol32(W[i+16], 22)
	}
	p := 0
	for i := 0; i < len(apiKey); i++ {
		p = mixByte(&S, &W, p, apiKey[i])
	}
	p = mixByte(&S, &W, p, 0x7c)
	ds := strconv.FormatInt(int64(day), 10)
	for i := 0; i < len(ds); i++ {
		p = mixByte(&S, &W, p, ds[i])
	}
	p = mixByte(&S, &W, p, 0x7c)
	for _, b := range identifier {
		p = mixByte(&S, &W, p, b)
	}
	S[7] ^= uint32(p)

	st := new(powState)
	T := st[0:powTableWords]
	K := st[0x1000 : 0x1000+powKeyWords]

	for i := 0; i < 64; i++ {
		r8 := i & 7
		X := (rol32(S[(i+3)&7], 7) ^ W[(5*i+(i>>5))&31]) + S[r8]
		m := X ^ (X >> 16)
		t := (W[(i+13)&31] | 1) * m
		y := rol32(S[(i-1)&7], 25) + uint32(i)
		q := t ^ y
		S[r8] = q ^ (q >> 14)
	}

	for i := 0; i < powTableWords; i++ {
		r8 := i & 7
		X := (rol32(S[(i+3)&7], 7) ^ W[(5*i+(i>>5))&31]) + S[r8]
		m := X ^ (X >> 16)
		t := (W[(i+13)&31] | 1) * m
		y := rol32(S[(i-1)&7], 25) + uint32(i)
		q := t ^ y
		q ^= q >> 14
		S[r8] = q
		T[i] = q ^ rol32(S[(i+6)&7], 19)
	}

	for j := powTableWords - 1; j >= 0; j-- {
		sv := S[j&7]
		tj := T[j]
		v := T[(sv^tj)&0xfff]
		v = rol32(v, j&31)
		v = ((v ^ sv) + tj)
		T[j] = v
		v = rol32(v, 3)
		S[j&7] = v + sv
	}

	for k := 0; k < powKeyWords; k++ {
		r8 := k & 7
		X := (rol32(S[(k+3)&7], 7) ^ W[(5*k+(k>>5))&31]) + S[r8]
		m := X ^ (X >> 16)
		t := (W[(k+13)&31] | 1) * m
		y := rol32(S[(k-1)&7], 25) + uint32(k)
		q := t ^ y
		q ^= q >> 14
		S[r8] = q
		K[k] = q + W[k&31]
	}

	for s := 0; s < 4; s++ {
		r8 := s & 7
		X1 := (rol32(S[(s+3)&7], 7) ^ W[(5*s+(s>>5))&31]) + S[r8]
		m1 := X1 ^ (X1 >> 16)
		t1 := (W[(s+13)&31] | 1) * m1
		y1 := rol32(S[(s-1)&7], 25) + uint32(s)
		q1 := t1 ^ y1
		q1 ^= q1 >> 14
		S[r8] = q1
		st[powSeedAOffset+s] = q1

		X2 := (rol32(S[(s+7)&7], 7) ^ W[(5*(s+4)+((s+4)>>5))&31]) + S[(s+4)&7]
		m2 := X2 ^ (X2 >> 16)
		t2 := (W[(s+17)&31] | 1) * m2
		y2 := rol32(S[(s+3)&7], 25) + uint32(s+4)
		q2 := (y2 ^ t2)
		q2 ^= q2 >> 14
		S[(s+4)&7] = q2
		st[powSeedBOffset+s] = q2
	}

	buf := []byte(morphePerm)
	for i := 15; i > 0; i-- {
		X := (rol32(S[(i+3)&7], 7) ^ W[(5*i+(i>>5))&31]) + S[i&7]
		m := X ^ (X >> 16)
		t := (W[(i+13)&31] | 1) * m
		y := rol32(S[(i-1)&7], 25) + uint32(i)
		q := t ^ y
		q ^= q >> 14
		S[i&7] = q
		rem := int((q >> 8) % uint32(i+1))
		buf[i], buf[rem] = buf[rem], buf[i]
	}

	var target uint32
	prev := 0
	for r9 := 0; r9 < 6; r9++ {
		r8 := 0
		for ; r8 < 16; r8++ {
			if buf[r8] == morpheChars[r9] {
				break
			}
		}
		nib := (r8 - r9 - prev) & 0xf
		target |= uint32(nib) << (4 * r9)
		prev = r8
	}
	st[powTargetIndex] = target
	return st
}

func CompleteRequest(body, identifier []byte, day int32) ([]byte, error) {
	if body == nil {
		return nil, ErrNullBody
	}
	if identifier == nil {
		return nil, ErrNullIdentifier
	}
	if len(identifier) > maxIdentifier {
		return nil, ErrBadBody
	}
	if len(body) == 0 || body[0] != '{' || body[len(body)-1] != '}' {
		return nil, ErrBadBody
	}
	st := buildPowState(identifier, day)
	salt := st.solve()
	out := make([]byte, 0, len(body)+16)
	out = append(out, body[:len(body)-1]...)
	out = append(out, `,"salt":`...)
	out = strconv.AppendUint(out, uint64(salt), 10)
	out = append(out, '}')
	return out, nil
}

func appendVarint(b []byte, v uint64) []byte {
	for v >= 0x80 {
		b = append(b, byte(v)|0x80)
		v >>= 7
	}
	return append(b, byte(v))
}

func appendBytesField(b []byte, field uint64, data []byte) []byte {
	b = appendVarint(b, field<<3|2)
	b = appendVarint(b, uint64(len(data)))
	return append(b, data...)
}

func MintPoToken(inputData []byte) ([]byte, error) {
	if inputData == nil {
		return nil, ErrNullIdentifier
	}
	n := len(inputData)
	if n > maxInputData {
		n = maxInputData
	}
	var descriptor []byte
	if n > 0 {
		descriptor = appendBytesField(descriptor, 2, inputData[:n])
	}
	descriptor = appendBytesField(descriptor, 3, []byte(packageName))
	descriptor = appendBytesField(descriptor, 4, descriptorValue)
	descriptor = appendBytesField(descriptor, 5, challengeValue)

	block, err := aes.NewCipher(aesKeyValue)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	iv := make([]byte, 12)
	if _, err := rand.Read(iv); err != nil {
		return nil, err
	}
	ciphertext := gcm.Seal(nil, iv, descriptor, nil)

	encryptData := make([]byte, 0, 5+12+len(ciphertext))
	encryptData = append(encryptData, 1)
	encryptData = append(encryptData,
		byte((aesKeyID>>24)&0xff), byte((aesKeyID>>16)&0xff), byte((aesKeyID>>8)&0xff), byte(aesKeyID&0xff))
	encryptData = append(encryptData, iv...)
	encryptData = append(encryptData, ciphertext...)

	result := appendBytesField(nil, 1, encryptData)
	result = appendBytesField(result, 2, tokenDataValue)
	return appendBytesField(nil, 1, result), nil
}
