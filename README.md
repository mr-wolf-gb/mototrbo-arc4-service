# DMR Enhanced Privacy ARC4 service

A Go HTTP service for applying and removing Motorola Enhanced Privacy (ARC4-40) to packed AMBE+2 voice frames. It accepts an entire call's frames in order, generates or reads the DMR Privacy Indicator (PI) header, and handles the ARC4 message-indicator advance every 18 frames.

This service does not open an IPSC connection or connect to DMRHub, an SLR 5500, or a browser. It processes the 7-byte AMBE+2 frame payloads at the DMR voice layer. A separate network adapter must extract/reassemble call frames from your authorized DMRHub integration, pass them here, and put the resulting frames and PI header back into valid DMR call bursts. Do not point it at arbitrary third-party radio traffic.

## Requirements

- Go 1.23 or newer. The service uses only the Go standard library.
- A 5-byte Enhanced Privacy key and its 8-bit key ID from your authorized CPS configuration.
- An API bearer token of at least 32 characters.

## Configure and run

Keep the key and API token in a secret manager or protected environment file. Do not put them in browser JavaScript, source control, or chat.

```sh
export RADIO_ARC4_KEY_HEX='0123456789' # placeholder only; replace with your configured key
export RADIO_KEY_ID='15'                # example format only; replace with your configured key ID
export RADIO_API_TOKEN='replace-with-a-random-secret-of-at-least-32-characters'
export LISTEN_ADDR='127.0.0.1:8080'
go run .
```

The service binds to localhost by default. If remote/browser access is required, place it behind HTTPS, authenticated access control, rate limiting, and a restrictive network policy. The bearer token is a service credential and should not be embedded into a public web application.

## Encrypt a call

Send frames in DMR call order. Each entry is one 49-bit AMBE+2 frame encoded as exactly 7 bytes (14 hex characters). Use the DMR destination ID for `target`. A fresh random 32-bit message indicator is generated if omitted; callers must not reuse an MI with the same key.

```sh
curl -sS http://127.0.0.1:8080/v1/encrypt-call \
  -H 'Authorization: Bearer YOUR_API_TOKEN' \
  -H 'Content-Type: application/json' \
  -d '{"target":264,"frames":["F815F8CE4CFC80"]}'
```

The response contains the encrypted frames, key ID, message indicator, algorithm name, and a 12-byte PI-header encoding as `pi_header_hex`. The adapter must insert that PI header in the correct place in the DMR call. For actual radio interoperability, preserve the whole voice-call sequence and timing, not only the AMBE payloads.

## Decrypt a call

Pass the 12-byte PI header from the received call and the ordered 7-byte frame payloads:

```sh
curl -sS http://127.0.0.1:8080/v1/decrypt-call \
  -H 'Authorization: Bearer YOUR_API_TOKEN' \
  -H 'Content-Type: application/json' \
  -d '{"pi_header_hex":"21100F531699C40000010810","frames":["AB67353A058400"]}'
```

The service verifies the PI-header CRC, Motorola manufacturer ID, ARC4 algorithm ID, and configured key ID before decrypting. The PI header supplies the message indicator. An invalid header or mismatched key ID is rejected.

## API limits and behavior

- `GET /healthz` returns HTTP 204.
- `POST /v1/encrypt-call` encrypts call frames and produces the PI header fields.
- `POST /v1/decrypt-call` decrypts frames when the PI header matches the configured key ID.
- A request can contain up to 4,500 frames (250 superframes); the body limit is 1 MiB.
- Encryption and decryption are the same stream transformation. The 7 low-order padding bits in each frame's seventh byte are not altered.
- This implementation supports Enhanced Privacy ARC4-40 only. It does not support Basic Privacy, AES, DES, or DMR data packets.

## Verify

```sh
go test ./...
```

The tests compare ARC4 and PI-header output with a published DMR privacy test vector and verify call-frame round trips across superframe boundaries.
