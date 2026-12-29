# libpot.so Reverse Engineering and Protocol Notes

Target: native library shipped in Morphe MicroG 8.0.1
(`microg-8.0.1.apk`, GitHub release `8.0.1`).

APK SHA-256:
`23eaef180f0c7ac0cc8ea2a9ad8fbeb9ff354422947c7ad591ce54f473020e4f`

`libpot.so` is present for four Android ABIs. All four export the same two JNI
functions, use the same constants, and behave the same.

| ABI | size | SHA-256 |
|---|---:|---|
| x86_64 | 1,689,304 | `af7952f3385ee713daa2be08db60a158d255e55e7f04bd81a9869a852dffaf26` |
| arm64-v8a | 1,296,824 | `9e894bb7ff9bc19e9d080e9349d97d98538cdafdf0e370991430dcbf17be7d6a` |
| armeabi-v7a | 1,154,300 | `6471476b544279887ab0301006d3a8fd00416e7295704dbb5f2257c182c456d8` |
| x86 | 1,685,172 | `fe6ec59339e5de5f9cb0efa7565c9ac8b537d1cd95a123a4c551dcfa6dd00ad8` |

The file is a stripped ELF shared object built with Android clang 18.0.4. It
contains libc++/libc++abi/libunwind, nanopb, software AES plus AES-NI/PCLMUL,
ChaCha20, and a custom obfuscation runtime.

The library is proprietary. Strings inside it state:
`Copyright 2026 Morphe. All rights reserved. This file is NOT open source and is NOT free to use...`
and reference `https://github.com/MorpheApp/MicroG-RE`. The code in this
repository is an independent Go implementation of the observable behavior,
written for interoperability and research. The constants below come from the
binary.

## Java contract

Decompiled `org.microg.gms.potokens.RemoteService`:

```kotlin
init { System.loadLibrary("pot") }

private external fun nativeMintPoToken(inputData: ByteArray): ByteArray
private external fun nativeCompleteRequest(body: ByteArray, identifier: ByteArray, day: Int): ByteArray
```

`nativeCompleteRequest` is called while preparing a request to
`https://api.morphe.software/v2/microg_token`. `body` is a JSON object built by
the Java code, `identifier` is the request input data, and
`day = (int)(System.currentTimeMillis() / 86400000)`.

`nativeMintPoToken` is called only for `com.google.android.youtube`. It returns
a serialized `PoTokenResultWrap` protobuf. It does not perform network I/O.

## Constants

All constants used by the two functions:

| Name | Value |
|---|---|
| API key string | `Only for official Morphe releases. Use by any other app or service is not permitted.` (84 bytes) |
| Marker 1 | `MORPHE` |
| Marker 2 | `MORPHEANDSILCTUY` (16 bytes, 16 distinct letters) |
| Package name | `com.google.android.youtube` (26 bytes) |
| Descriptor 32-byte value | `3d7a1223019aa39d9ea0e3436ab7c0896bfb4fb679f4de5fe7c23f326c8f994a` |
| Challenge value (85 bytes, Descriptor field 5) | `010237fdb624e5545b850bb986fc079e9c0201a3bc885793adb611c0d838942a8beaf5c579a016cf9dd88b0df15d71871c0397abfd931e74180bd8e60f42295c36b4dbfdb81624f92d2394d7207fb97227b6d674b2` |
| `tokenData` (53 bytes) | `010237fdb687595a87f2f5652435774d257c35c5265ca5d68e40ae00f6246dbe61fb202da8c9ebd8d8cc8843326014c93279193985` |
| Tink `KeySet` (92 bytes) | `08edcd93d30712540a480a30747970652e676f6f676c65617069732e636f6d2f676f6f676c652e63727970746f2e74696e6b2e41657347636d4b657912121a1020db76f903ef2745e94f87bc2cffe6db1801100118edcd93d3072001` |
| AES-128-GCM key | `20db76f903ef2745e94f87bc2cffe6db` (16 bytes) |
| AES key id | `0x7a64e6ed` (varint `ed cd 93 d3 07`) |

The 85-byte challenge value, the 53-byte `tokenData`, and the 92-byte `KeySet`
are fields 1, 2 and 3 of a hard-coded `Challenge` protobuf. The same three
values appear in the older `MorpheApp/PotHelper` `libpot.so`, where they are
stored as a 236-byte `.rodata` blob at offset `0x10c0`. The newer library
reconstructs them through obfuscated code, and its outputs use the same bytes.

## nativeCompleteRequest

### Behavior

Inputs: `body` (byte array), `identifier` (byte array), `day` (int32).

1. `nil` body or identifier throws `NullPointerException` with message `body`
   or `identifier`.
2. `len(identifier) > 2048` throws `IllegalArgumentException` with message
   `body`.
3. `body` must be non-empty and start with `{` and end with `}`. Otherwise it
   throws `IllegalArgumentException` with message `body`.
4. The function derives a 0x40b4-byte PoW state from `identifier` and `day`.
5. Four parallel workers search for the smallest `n >= 0` such that
   `powHash(state, n) == state.target`. Lanes are `n = i, i+4, i+8, ...` for
   `i = 0..3`; a shared atomic minimum stops workers once `n >= best`.
6. The result is `body` with the final `}` replaced by `,"salt":<n>}`.

`body` does not affect the PoW state. Only `identifier` and `day` do. The same
identifier and day always produce the same salt. The salt is 24-bit or smaller
in normal cases because the hash comparison uses a 24-bit target.

### PoW state generation

Scratch state during generation:

- `W[32]` (`uint32` array): 128 bytes formed by repeating the 84-byte API key,
  read as 32 little-endian words.
- `S[8]` (`uint32` array): rolling state.
- `p` (`int`): byte counter.
- `T[4096]`, `K[36]`, four seed values `A,B,C,D`, four seed values
  `E,m1,F,m2`, and a 24-bit `target`.

Helper (`rol32` is a 32-bit left rotation):

```text
mix_byte(byte b):
    i = p
    x = (((i << 8) | b) ^ S[i & 7])
    x = rol32(x, (i & 7) + 5)
    m = (W[i & 31] | 1) * x
    S[i & 7] = m
    q = m ^ (S[(i + 5) & 7] >> 11)
    S[(i + 1) & 7] += q
    p = i + 1
```

Initialization and input hashing:

```text
W_bytes[i] = API_KEY[i % 84] for i = 0..127
W = little-endian uint32 words of W_bytes
S[i] = W[i] ^ rol32(W[i + 8], 11) ^ rol32(W[i + 16], 22) for i = 0..7
p = 0
for each byte b of API_KEY: mix_byte(b)        # 84 bytes -> p = 84
mix_byte(0x7c)                                 # p = 85
for each ASCII digit of decimal(day): mix_byte(digit)
mix_byte(0x7c)
for each byte b of identifier: mix_byte(b)
S[7] ^= p
```

`decimal(day)` is the normal signed decimal representation (`-5`,
`-2147483648`, `0`, `20807`). This matches the binary for positive and
negative int32 values.

Expansion, in order. All arithmetic is `uint32` with wraparound.

```text
# warm-up, 64 steps
for i in 0..63:
    X = (rol32(S[(i+3)&7], 7) ^ W[(5*i + (i>>5)) & 31]) + S[i&7]
    m = X ^ (X >> 16)
    t = (W[(i+13)&31] | 1) * m
    y = rol32(S[(i-1)&7], 25) + i
    q = (t ^ y)
    S[i&7] = q ^ (q >> 14)

# table pass 1, ascending
for i in 0..4095:
    X = (rol32(S[(i+3)&7], 7) ^ W[(5*i + (i>>5)) & 31]) + S[i&7]
    m = X ^ (X >> 16)
    t = (W[(i+13)&31] | 1) * m
    y = rol32(S[(i-1)&7], 25) + i
    q = (t ^ y)
    q ^= q >> 14
    S[i&7] = q
    T[i] = q ^ rol32(S[(i+6)&7], 19)

# table pass 2, descending
for j in 4095..0:
    sv = S[j&7]
    tj = T[j]
    v = T[(sv ^ tj) & 0xfff]
    v = rol32(v, j & 31)
    v = (v ^ sv) + tj
    T[j] = v
    v = rol32(v, 3)
    S[j&7] = v + sv

# 36 round keys
for k in 0..35:
    X = (rol32(S[(k+3)&7], 7) ^ W[(5*k + (k>>5)) & 31]) + S[k&7]
    m = X ^ (X >> 16)
    t = (W[(k+13)&31] | 1) * m
    y = rol32(S[(k-1)&7], 25) + k
    q = (t ^ y)
    q ^= q >> 14
    S[k&7] = q
    K[k] = q + W[k & 31]

# four seed pairs
for s in 0..3:
    X1 = (rol32(S[(s+3)&7], 7) ^ W[(5*s + (s>>5)) & 31]) + S[s&7]
    m1 = X1 ^ (X1 >> 16)
    t1 = (W[(s+13)&31] | 1) * m1
    y1 = rol32(S[(s-1)&7], 25) + s
    q1 = (t1 ^ y1)
    q1 ^= q1 >> 14
    S[s&7] = q1
    seedA[s] = q1              # A,B,C,D

    X2 = (rol32(S[(s-1)&7], 7) ^ W[(5*(s+4) + ((s+4)>>5)) & 31]) + S[(s+4)&7]
    m2 = X2 ^ (X2 >> 16)
    t2 = (W[(s+17)&31] | 1) * m2
    y2 = rol32(S[(s+3)&7], 25) + (s+4)
    q2 = (y2 ^ t2)
    q2 ^= q2 >> 14
    S[(s+4)&7] = q2
    seedB[s] = q2              # E,m1,F,m2
```

Then the 16-byte buffer `buf = "MORPHEANDSILCTUY"` is shuffled with 15 swaps:

```text
for i in 15..1:
    X = (rol32(S[(i+3)&7], 7) ^ W[(5*i + (i>>5)) & 31]) + S[i&7]
    m = X ^ (X >> 16)
    t = (W[(i+13)&31] | 1) * m
    y = rol32(S[(i-1)&7], 25) + i
    q = (t ^ y)
    q ^= q >> 14
    S[i&7] = q
    rem = (q >> 8) % (i + 1)
    swap buf[i], buf[rem]
```

The target packs one nibble for each character of `"MORPHE"`:

```text
target = 0
prev = 0
for r9 in 0..5:
    r8 = index of MORPHE[r9] in buf (0..15)
    target |= ((r8 - r9 - prev) & 0xf) << (4 * r9)
    prev = r8
```

Final state layout (0x40b4 bytes, 0x102d uint32 words):

| Byte offset | Word offset | Contents |
|---:|---:|---|
| 0x0000 | 0x0000 | `T[4096]` |
| 0x4000 | 0x1000 | `K[36]` |
| 0x4090 | 0x1024 | `A, B, C, D` |
| 0x40a0 | 0x1028 | `E, m1, F, m2` |
| 0x40b0 | 0x102c | `target` (24-bit) |

In the hash, `m1` and `m2` are ORed with 1.

### PoW hash and search

The worker at `0x172450` evaluates a 36-round ARX hash for nonce `n`:

```text
A,B,C,D,E,F,m1,m2,target from state
m1 |= 1; m2 |= 1
eax = B + m1*n
edx = A ^ n
esi = rol32(n,16) ^ C
ecx = D - m2*n

for round r8 in 0..35:
    ebp = ecx
    t = T[((ecx >> 9) + edx) & 0xfff]
    r15 = K[r8] ^ t
    idx = t >> 29
    if idx > 6:
        r12 = (esi >> 15) ^ esi
        ecx = (r15 | 1) * r12
    else switch idx:
        0: ecx = (r15 | 1) * esi; eax ^= ecx; ecx = esi
        1: eax = rol32(eax + r15, 13) ^ esi; ecx = esi
        2: r12 = rol32(edx, 9) + (r15 & eax); esi -= r12; ecx = esi
        3: ecx = (r15 ^ esi) & 0xfff; eax += T[ecx]; ecx = esi
        4: ecx = (r15 + esi) & 0xfff; edx ^= T[ecx]; ecx = esi
        5: esi = rol32(esi, eax & 31) ^ r15; ecx = esi
        6: r12 = rol32(r15, edx & 31); eax = ~eax + r12; ecx = esi
    r12 = edx
    ebp = rol32(ebp ^ edx, 11)
    edx = ebp + r15
    esi = (edx >> 7) ^ eax
    eax = rol32(esi, 21) + r12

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
```

The original binary searches `n` from 0 to `0x7fffffff` in four lanes and keeps
the smallest matching `n`. A single-threaded loop from `n = 0` upward gives the
same result. The Go implementation uses four goroutines and an atomic minimum.

### Verified vectors

The state generator matches the binary byte-for-byte on these cases (and the
salt matches the original `nativeCompleteRequest` output):

| identifier | day | salt |
|---|---:|---:|
| `com.google.android.youtube` | 20807 | 1700752 |
| `abc` | -5 | 19470833 |
| empty | 0 | 17075856 |
| `x` * 300 | 1000000 | 13193421 |
| `test-identifier` | -2147483648 | 34340875 |

Sample input body:

```json
{"clientVersion": 1, "packageName": "com.google.android.youtube", "statement": "test-statement", "identifier": "com.google.android.youtube", "day": 20807}
```

Sample output:

```json
{"clientVersion": 1, "packageName": "com.google.android.youtube", "statement": "test-statement", "identifier": "com.google.android.youtube", "day": 20807,"salt":1700752}
```

## nativeMintPoToken

### Behavior

Input: `inputData` byte array.

- `null` throws `NullPointerException` with message `identifier`.
- The first `min(len(inputData), 1024)` bytes are used. Inputs longer than 1024
  bytes are truncated. An empty input omits Descriptor field 2.

Output: serialized `PoTokenResultWrap` protobuf:

```text
PoTokenResultWrap {
  field 1 (bytes) = PoTokenResult {
    field 1 (bytes) = encryptData,
    field 2 (bytes) = tokenData (fixed 53-byte constant)
  }
}
```

`encryptData` layout:

```text
byte 0         = 0x01
bytes 1..4     = key id 0x7a64e6ed, big-endian
bytes 5..16    = 12-byte random IV from getrandom
bytes 17..     = AES-128-GCM ciphertext followed by 16-byte tag
```

The GCM key is `20db76f903ef2745e94f87bc2cffe6db`. No AAD is used. The encrypted
plaintext is a `Descriptor` protobuf with fields in ascending field order:

```text
field 2 (bytes)  = inputData for the first min(len, 1024) bytes (omitted if empty)
field 3 (string) = "com.google.android.youtube"
field 4 (bytes)  = 3d7a1223019aa39d9ea0e3436ab7c0896bfb4fb679f4de5fe7c23f326c8f994a
field 5 (bytes)  = the 85-byte challenge value
```

Protobuf tag bytes are `0x12`, `0x1a`, `0x22`, `0x2a` for fields 2..5.
Strings/bytes use ordinary varint length prefixes. Empty field 2 is omitted
entirely, which matches the original binary.

The `tokenData` field is the fixed 53-byte value listed in the constants table.

### Verified sizes and contents

Tested against the original library under emulation. For all cases, `tokenData`,
key id, AES key, decrypted fields 3..5, and field 2 bytes matched.

| input length | output bytes | plaintext bytes |
|---:|---:|---:|
| 0 | 243 | 149 |
| 3 | 248 | 154 |
| 32 | 277 | 183 |
| 1024 | 1270 | 1176 |
| 1025 | 1270 | 1176 (truncated to 1024) |

Example for 32 zero bytes:

- `encryptData` starts with `01 7a 64 e6 ed` + 12-byte IV.
- Plaintext fields: field 2 = 32 zero bytes, field 3 = 26-byte package name,
  field 4 = 32-byte constant, field 5 = 85-byte challenge.
- Output starts with `0a <len> 0a <len> ...` because of the two nested field 1
  wrappers.

### Original protection layers (implementation details)

The original library hides the constants and logic with control-flow
flattening, XOR-0xAA string encoding in `.data`, a shuffled `.rodata` pool, and
a runtime unpacker that ChaCha20-decrypts a 790-byte x86-64 capsule (key = XOR
of two 32-byte constants at `.rodata` `0x144af0` and `0x144b10`, nonce zero,
counter starts at 1), maps it RW, then `mprotect`s it RX. The capsule provides
obfuscated table-based ADD/XOR/SHL primitives using tables at `0xd46c0`,
`0x1146c0`, `0x1246c0`, and `0x1446c0`. `nativeMintPoToken` also performs
anti-debug and anti-emulator checks (`/proc/self/status` `TracerPid:` and
system properties `goldfish`, `ranchu`, `qemu`, `emulator`, `sdk_gphone`,
`vbox`) and calls a heavy obfuscated routine at `0x1693b0` that reproduces or
validates the fixed Challenge values. None of this affects the input/output
contract above; the Go client computes the result directly.

## Error behavior summary

| Case | Java exception |
|---|---|
| `nativeCompleteRequest` null body | `NullPointerException("body")` |
| `nativeCompleteRequest` null identifier | `NullPointerException("identifier")` |
| `nativeCompleteRequest` identifier length > 2048 | `IllegalArgumentException("body")` |
| `nativeCompleteRequest` body empty or not `{...}` | `IllegalArgumentException("body")` |
| `nativeMintPoToken` null input | `NullPointerException("identifier")` |

## Go client

Files:

- `pot_readable.go`: `CompleteRequest`, `MintPoToken`, PoW state generation and hash.
- `jni_android.go`: Android JNI wrapper and error mapping.
- `main.go`: CLI wrapper.
- `go.mod`: module definition, standard library only.

Build:

```bash
go build -o potclient .
```

Examples:

```bash
# Add the PoW salt to a request body.
./potclient complete -body body.json -identifier com.google.android.youtube -day 20807

# Mint a local PoToken for an input file.
./potclient mint -in input.bin -out token.bin

# Read input from stdin and write raw protobuf bytes to stdout.
cat input.bin | ./potclient mint > token.bin
```

`complete` writes the modified JSON body to stdout unless `-out` is given.
`mint` writes raw protobuf bytes to stdout unless `-out` is given.

The GitHub Actions workflow builds Android JNI libraries for the four ABIs and uploads `lib/<abi>/libpot.so` files as the `libpot-android` artifact. The JNI wrapper exports the two `Java_org_microg_gms_potokens_RemoteService_*` symbols and maps the documented input errors to Java exceptions.

The `nativeCompleteRequest` path returns the same salt as the original library
for the vectors above. The `nativeMintPoToken` output decrypts with the fixed
AES key to the same Descriptor fields and lengths as the original library.
`MintPoToken` uses `crypto/rand` for the IV, so ciphertext bytes differ between
runs while the decrypted content stays identical.
