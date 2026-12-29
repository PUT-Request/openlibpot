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
	apiKey        = "Only for official Morphe releases. Use by any other app or service is not permitted."
	packageName   = "com.google.android.youtube"
	morpheChars   = "MORPHE"
	morphePerm    = "MORPHEANDSILCTUY"
	aesKeyID      = uint32(0x7a64e6ed)
	maxIdentifier = 0x800
	maxInputData  = 0x400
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

func mustHex(value string) []byte {
	decoded, err := hex.DecodeString(value)
	if err != nil {
		panic(err)
	}
	return decoded
}

func rotateLeft32(value uint32, amount int) uint32 {
	return bits.RotateLeft32(value, amount&31)
}

type powState struct {
	table           [4096]uint32
	roundKeys       [36]uint32
	seedA           uint32
	seedB           uint32
	seedC           uint32
	seedD           uint32
	seedE           uint32
	seedMultiplier1 uint32
	seedF           uint32
	seedMultiplier2 uint32
	target          uint32
}

func (state *powState) hash(nonce uint32) uint32 {
	multiplier1 := state.seedMultiplier1 | 1
	multiplier2 := state.seedMultiplier2 | 1

	accumulator := state.seedB + multiplier1*nonce
	diffuser := state.seedA ^ nonce
	rotation := rotateLeft32(nonce, 16) ^ state.seedC
	counter := state.seedD - multiplier2*nonce

	for round := 0; round < 36; round++ {
		previousCounter := counter
		tableIndex := ((counter >> 9) + diffuser) & 0xfff
		tableValue := state.table[tableIndex]
		roundKey := state.roundKeys[round] ^ tableValue

		switch tableValue >> 29 {
		case 0:
			counter = (roundKey | 1) * rotation
			accumulator ^= counter
			counter = rotation
		case 1:
			accumulator = rotateLeft32(accumulator+roundKey, 13) ^ rotation
			counter = rotation
		case 2:
			extra := rotateLeft32(diffuser, 9)
			counter = roundKey & accumulator
			extra += counter
			rotation -= extra
			counter = rotation
		case 3:
			counter = (roundKey ^ rotation) & 0xfff
			accumulator += state.table[counter]
			counter = rotation
		case 4:
			counter = (roundKey + rotation) & 0xfff
			diffuser ^= state.table[counter]
			counter = rotation
		case 5:
			rotation = rotateLeft32(rotation, int(accumulator&31)) ^ roundKey
			counter = rotation
		case 6:
			extra := rotateLeft32(roundKey, int(diffuser&31))
			accumulator = ^accumulator + extra
			counter = rotation
		default:
			extra := (rotation >> 15) ^ rotation
			counter = (roundKey | 1) * extra
		}

		previousDiffuser := diffuser
		previousCounter ^= diffuser
		previousCounter = rotateLeft32(previousCounter, 11)
		diffuser = previousCounter + roundKey
		rotation = (diffuser >> 7) ^ accumulator
		accumulator = rotateLeft32(rotation, 21) + previousDiffuser
	}

	accumulator = rotateLeft32(accumulator, 7)
	diffuser ^= state.seedE
	accumulator += diffuser
	counter ^= state.seedF
	counter += rotation
	counter = rotateLeft32(counter, 19)
	counter ^= accumulator
	accumulator = (counter >> 15) ^ counter
	accumulator *= multiplier1
	counter = (accumulator >> 13) ^ accumulator
	counter *= multiplier2
	accumulator = counter >> 16
	counter &= 0xffffff
	return counter ^ accumulator
}

func (state *powState) solve() uint32 {
	var best atomic.Uint32
	best.Store(0xffffffff)

	var workers sync.WaitGroup
	for lane := uint64(0); lane < 4; lane++ {
		workers.Add(1)
		go func(start uint64) {
			defer workers.Done()
			iterations := 0
			for nonce := start; nonce <= 0x7fffffff; nonce += 4 {
				if iterations&0xff == 0 && uint32(nonce) >= best.Load() {
					return
				}
				iterations++
				if state.hash(uint32(nonce)) != state.target {
					continue
				}
				for {
					current := best.Load()
					if uint32(nonce) >= current || best.CompareAndSwap(current, uint32(nonce)) {
						return
					}
				}
			}
		}(lane)
	}
	workers.Wait()
	return best.Load()
}

func mixByte(rolling *[8]uint32, keyWords *[32]uint32, position int, value byte) int {
	i := uint32(position)
	word := ((i << 8) | uint32(value)) ^ rolling[i&7]
	word = rotateLeft32(word, int((i&7)+5))
	mixed := (keyWords[i&31] | 1) * word
	rolling[i&7] = mixed
	follow := mixed ^ (rolling[(i+5)&7] >> 11)
	rolling[(i+1)&7] += follow
	return position + 1
}

func nextRollingValue(rolling *[8]uint32, keyWords *[32]uint32, index int) uint32 {
	i := uint32(index)
	x := (rotateLeft32(rolling[(i+3)&7], 7) ^ keyWords[(5*i+(i>>5))&31]) + rolling[i&7]
	mixed := x ^ (x >> 16)
	combined := (keyWords[(i+13)&31] | 1) * mixed
	y := rotateLeft32(rolling[(i-1)&7], 25) + i
	q := combined ^ y
	q ^= q >> 14
	rolling[i&7] = q
	return q
}

func buildPowState(identifier []byte, day int32) *powState {
	keyBytes := make([]byte, 128)
	for i := range keyBytes {
		keyBytes[i] = apiKey[i%len(apiKey)]
	}

	var keyWords [32]uint32
	for i := range keyWords {
		keyWords[i] = binary.LittleEndian.Uint32(keyBytes[i*4:])
	}

	var rolling [8]uint32
	for i := range rolling {
		rolling[i] = keyWords[i] ^ rotateLeft32(keyWords[i+8], 11) ^ rotateLeft32(keyWords[i+16], 22)
	}

	position := 0
	for i := 0; i < len(apiKey); i++ {
		position = mixByte(&rolling, &keyWords, position, apiKey[i])
	}
	position = mixByte(&rolling, &keyWords, position, 0x7c)
	for _, digit := range strconv.FormatInt(int64(day), 10) {
		position = mixByte(&rolling, &keyWords, position, byte(digit))
	}
	position = mixByte(&rolling, &keyWords, position, 0x7c)
	for _, b := range identifier {
		position = mixByte(&rolling, &keyWords, position, b)
	}
	rolling[7] ^= uint32(position)

	state := new(powState)
	for i := 0; i < 64; i++ {
		nextRollingValue(&rolling, &keyWords, i)
	}
	for i := 0; i < len(state.table); i++ {
		q := nextRollingValue(&rolling, &keyWords, i)
		state.table[i] = q ^ rotateLeft32(rolling[(i+6)&7], 19)
	}

	for j := len(state.table) - 1; j >= 0; j-- {
		seed := rolling[j&7]
		entry := state.table[j]
		value := state.table[(seed^entry)&0xfff]
		value = rotateLeft32(value, j&31)
		entry = (value ^ seed) + entry
		state.table[j] = entry
		rolling[j&7] = rotateLeft32(entry, 3) + seed
	}

	for k := 0; k < len(state.roundKeys); k++ {
		q := nextRollingValue(&rolling, &keyWords, k)
		state.roundKeys[k] = q + keyWords[k&31]
	}

	for s := 0; s < 4; s++ {
		q1 := nextRollingValue(&rolling, &keyWords, s)
		if s == 0 {
			state.seedA = q1
		} else if s == 1 {
			state.seedB = q1
		} else if s == 2 {
			state.seedC = q1
		} else {
			state.seedD = q1
		}

		x := (rotateLeft32(rolling[(s+7)&7], 7) ^ keyWords[(5*(s+4)+((s+4)>>5))&31]) + rolling[(s+4)&7]
		mixed := x ^ (x >> 16)
		combined := (keyWords[(s+17)&31] | 1) * mixed
		y := rotateLeft32(rolling[(s+3)&7], 25) + uint32(s+4)
		q2 := combined ^ y
		q2 ^= q2 >> 14
		rolling[(s+4)&7] = q2
		if s == 0 {
			state.seedE = q2
		} else if s == 1 {
			state.seedMultiplier1 = q2
		} else if s == 2 {
			state.seedF = q2
		} else {
			state.seedMultiplier2 = q2
		}
	}

	shuffled := []byte(morphePerm)
	for i := 15; i > 0; i-- {
		q := nextRollingValue(&rolling, &keyWords, i)
		swapIndex := int((q >> 8) % uint32(i+1))
		shuffled[i], shuffled[swapIndex] = shuffled[swapIndex], shuffled[i]
	}

	previous := 0
	for i := 0; i < len(morpheChars); i++ {
		position := 0
		for ; position < len(shuffled); position++ {
			if shuffled[position] == morpheChars[i] {
				break
			}
		}
		nibble := (position - i - previous) & 0xf
		state.target |= uint32(nibble) << (4 * i)
		previous = position
	}
	return state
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

	state := buildPowState(identifier, day)
	salt := state.solve()
	result := make([]byte, 0, len(body)+16)
	result = append(result, body[:len(body)-1]...)
	result = append(result, `,"salt":`...)
	result = strconv.AppendUint(result, uint64(salt), 10)
	result = append(result, '}')
	return result, nil
}

func appendVarint(buffer []byte, value uint64) []byte {
	for value >= 0x80 {
		buffer = append(buffer, byte(value)|0x80)
		value >>= 7
	}
	return append(buffer, byte(value))
}

func appendBytesField(buffer []byte, field uint64, data []byte) []byte {
	buffer = appendVarint(buffer, field<<3|2)
	buffer = appendVarint(buffer, uint64(len(data)))
	return append(buffer, data...)
}

func MintPoToken(inputData []byte) ([]byte, error) {
	if inputData == nil {
		return nil, ErrNullIdentifier
	}

	inputLength := len(inputData)
	if inputLength > maxInputData {
		inputLength = maxInputData
	}

	var descriptor []byte
	if inputLength > 0 {
		descriptor = appendBytesField(descriptor, 2, inputData[:inputLength])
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

	encryptedPayload := make([]byte, 0, 5+len(iv)+len(ciphertext))
	encryptedPayload = append(encryptedPayload, 1)
	encryptedPayload = append(encryptedPayload,
		byte((aesKeyID>>24)&0xff), byte((aesKeyID>>16)&0xff), byte((aesKeyID>>8)&0xff), byte(aesKeyID&0xff))
	encryptedPayload = append(encryptedPayload, iv...)
	encryptedPayload = append(encryptedPayload, ciphertext...)

	tokenResult := appendBytesField(nil, 1, encryptedPayload)
	tokenResult = appendBytesField(tokenResult, 2, tokenDataValue)
	return appendBytesField(nil, 1, tokenResult), nil
}
