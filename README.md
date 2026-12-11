# DMR Enhanced Privacy ARC4 service

A Go HTTP service for applying and removing Motorola Enhanced Privacy (ARC4-40) to packed AMBE+2 voice frames. It accepts an entire call's frames in order, generates or reads the DMR Privacy Indicator (PI) header, handles the ARC4 message-indicator advance every 18 frames, and inspects individual Motorola IPSC user packets.

The service does not open an IPSC connection or register with DMRHub. Its IPSC inspection endpoint parses one captured/forwarded user packet at a time and extracts metadata, AMBE frames, or data-burst content. Call-level ordering, PI-header association, live transport, and rewriting encrypted frames into outbound IPSC packets remain the responsibility of a network adapter. Do not point it at arbitrary third-party radio traffic.

## Requirements

- Go 1.24 or newer.
- [`dmrgo`](https://github.com/USA-RedDragon/dmrgo) for IPSC and AMBE payload parsing.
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

## Inspect an IPSC packet

`POST /v1/inspect-ipsc` accepts one IPSC user packet as hexadecimal UDP payload. It reports the opcode, source and destination IDs, timeslot, privacy/end flags, RTP sequence/timestamp, and burst type. Voice packets return three 7-byte AMBE+2 frames and their bad-frame flags. Data packets return their data type, bit length, and decoded data bytes; a PI Header data burst is marked with `privacy_header: true`.

```sh
curl -sS http://127.0.0.1:8080/v1/inspect-ipsc \
  -H 'Authorization: Bearer YOUR_API_TOKEN' \
  -H 'Content-Type: application/json' \
  -d '{"packet_hex":"IPSC_UDP_PAYLOAD_HEX"}'
```

### IPSC user-packet structure

Offsets below are zero-based from the first byte of the IPSC UDP payload. They exclude any optional authentication trailer. The packet begins with a common 31-byte header; the opcode selects group/private voice or data.

| Offset | Length | Field |
|---:|---:|---|
| 0 | 1 | Opcode: `0x80` group voice, `0x81` private voice, `0x83` group data, `0x84` private data |
| 1–4 | 4 | Sending repeater/peer ID |
| 5 | 1 | Call sequence ID |
| 6–8 | 3 | Source subscriber/radio ID |
| 9–11 | 3 | Destination talkgroup or radio ID |
| 12 | 1 | Call type/priority; commonly `0x02` voice and `0x01` data |
| 13–16 | 4 | Motorola call-control field |
| 17 | 1 | Call info: bit 7 privacy flag, bit 6 end flag, bit 5 timeslot 2 |
| 18–29 | 12 | RTP header: sequence at 20–21, timestamp at 22–25, SSRC at 26–29 |
| 30 | 1 | Burst/data type; `0x0A` is voice, `0x1F` is raw burst, other values identify DMR data types |
| 31 onward | variable | Voice or data burst body |

For voice bursts, the first body byte is the body length, followed by a control byte and 19 packed AMBE bytes. Layout A is 52 bytes total (31-byte header plus 21-byte body). Layouts B/C/D/F are 57 bytes total and add four embedded-signalling bytes and an EMB byte. Layout E is 66 bytes total and carries the same embedded fields plus the 9-byte full Link Control value. The 19 packed bytes contain three 49-bit AMBE+2 frames and two bad-frame bits; this service unpacks them into three separate 7-byte frames.

Data-burst bodies start with a status byte and a 16-bit word count at offsets 31–33. When a body is present, offsets 34–35 hold flags and 36–37 hold the data bit count. Decoded data bytes start at offset 38 and are padded to 16-bit words; any trailing bytes are metadata such as slot-type or RSSI information. A PI Header is identified by the DMR data type in the burst field, and its decoded payload is returned as `data_hex`.

This packet map follows the open-source [`dmrgo` IPSC decoder](https://github.com/USA-RedDragon/dmrgo/tree/v2.1.0/v2/transport/ipsc) and the community [IPSC packet reference](https://github.com/n0mjs710/ipsc2hbp/blob/main/ipsc_packet_reference.md). IPSC is Motorola-specific; some control fields are reverse-engineered rather than defined by a public Motorola protocol specification.

Supply only the IPSC user packet payload, not Ethernet/IP/UDP headers. The IPSC parser expects the authentication trailer to be removed. If the peer's IPSC authentication is enabled and the captured UDP payload ends in a 20-byte HMAC-SHA1 trailer, set `auth_trailer_bytes` to `20`; the service strips those bytes but does not verify the HMAC. For example, add `"auth_trailer_bytes":20` to the JSON object. The endpoint handles user opcodes `0x80`, `0x81`, `0x83`, and `0x84`; it does not parse peer registration or keepalive packets.

The extracted frames from a single packet are not a complete call. Preserve and order all voice bursts, and associate them with the correct PI header and call, before calling `/v1/decrypt-call`. The inspection endpoint does not itself decrypt, rewrite, or transmit IPSC packets.

## API limits and behavior

- `GET /healthz` returns HTTP 204.
- `POST /v1/encrypt-call` encrypts call frames and produces the PI header fields.
- `POST /v1/decrypt-call` decrypts frames when the PI header matches the configured key ID.
- `POST /v1/inspect-ipsc` parses one IPSC user packet and extracts AMBE voice frames or data-burst payload.
- A request can contain up to 4,500 frames (250 superframes); the body limit is 1 MiB.
- Encryption and decryption are the same stream transformation. The 7 low-order padding bits in each frame's seventh byte are not altered.
- Encryption/decryption supports Enhanced Privacy ARC4-40 only. It does not decrypt Basic Privacy, AES, or DES. IPSC inspection extracts data-burst bytes but does not decode higher-level DMR data applications.

## Verify

```sh
go test ./...
```

The tests compare ARC4 and PI-header output with a published DMR privacy test vector and verify call-frame round trips across superframe boundaries.
