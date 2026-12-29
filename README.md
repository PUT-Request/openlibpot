<p align="center">
  <img src="banner.png" alt="OpenLibPot">
</p>

OpenLibPot contains a Go implementation of the two native functions in `libpot.so` from Morphe MicroG 8.0.1, plus protocol notes from reverse engineering the library.

## Files

- `pot_readable.go`: request PoW salt for `nativeCompleteRequest` and local PoToken mint for `nativeMintPoToken`.
- `main.go`: command line wrapper.
- `jni_android.go`: Android JNI exports for `libpot.so`.
- `DOCUMENTATION.md`: binary layout, constants, algorithms, edge cases, and test vectors.
- `LICENSE`: Zenith Source-Available No-Claude License (MITNC Strict).
- `CLAUDE.md`: access policy for Claude and Anthropic tools.

## Build

```bash
go build -o potclient .
```

## Usage

```bash
# Add the PoW salt to a request body.
./potclient complete -body body.json -identifier com.google.android.youtube -day 20807

# Mint a local PoToken for an input file.
./potclient mint -in input.bin -out token.bin

# Read inputData from stdin and write raw protobuf bytes to stdout.
cat input.bin | ./potclient mint > token.bin
```

`complete` prints the JSON body with `,"salt":N` inserted before the closing brace. `mint` prints raw `PoTokenResultWrap` protobuf bytes. Use `-out` for a file.

## Android JNI

The GitHub Actions workflow `.github/workflows/android.yml` runs the Go tests, builds a host JNI library and calls both native methods from a JVM, then builds `libpot.so` for `arm64-v8a`, `armeabi-v7a`, `x86`, and `x86_64`, checks both JNI exports, and uploads them as the `libpot-android` artifact. The library exports `Java_org_microg_gms_potokens_RemoteService_nativeMintPoToken` and `Java_org_microg_gms_potokens_RemoteService_nativeCompleteRequest` for the existing `RemoteService` methods.

## Verification

- `complete` with `com.google.android.youtube` and day `20807` returns salt `1700752`, the same value as the original library.
- `mint` uses AES-128-GCM with the key and key id from the library's Tink `KeySet`. The decrypted `Descriptor` fields and `tokenData` match the original library for empty input, 3 bytes, 32 bytes, 1024 bytes, and 1025 bytes (truncated to 1024).

## Legal

This project is source-available under MITNC Strict (Zenith Source-Available No-Claude License v1.0). Claude Code, Anthropic models and agents, and tools that transmit covered material to Anthropic are not authorized. See LICENSE.

`libpot.so` is proprietary software from Morphe, is not included in this repository, and is not affiliated with this project. The constants and behavior in this repository are documented from the public APK release for interoperability and research. If you use any part of this work, you are responsible for checking that your use is permitted where you live.
