# Experimental helper protocol v1

One process performs one operation, selected by its first frame (I for TLS capture,
Q for offline selected-path verification, B for container/key operations). Input and output use independent binary
stdio streams (binary mode explicitly selected on Windows). Each frame consists
of a one-byte type, a four-byte unsigned big-endian payload length, and payload.
Maximum payload is 1 MiB; traffic and step counts also have hard limits. Unknown
frames, truncation or oversized declarations fail the operation.

Parent → helper:

| Type | Payload |
|---|---|
| I | version byte 1; min TLS u16; max TLS u16; OCSP flag byte 0/1; SNI length u16; SNI bytes; ALPN length u16; length-prefixed ALPN vector |
| D | 1–16384 bytes from the authorized transport, in response to R |
| E | empty: transport EOF |

Helper → parent:

| Type | Payload |
|---|---|
| V | OpenSSL build/version string |
| O | TLS records to write to the existing transport |
| R | empty: request another transport read |
| C | one DER certificate; repeated in server order, at most 32 |
| T / Y / P | negotiated TLS version / cipher / ALPN |
| S | received OCSP staple, if present; unverified |
| Z | empty: local handshake completed; require clean process exit too |
| F | bounded failure text; preserve preceding C frames as partial data |

Parent controls process and transport deadlines and closes both on cancellation.
The TLS operation never passes passwords, keys, socket addresses or arbitrary command flags.
The helper cannot select a new destination using this protocol. This is a code
contract, not an OS security sandbox. Library initialization disables automatic
OpenSSL configuration loading; the parent's helper environment is restricted.

The TLS operation has no trust-success frame. The diagnostic helper uses SSL_VERIFY_NONE solely for collection;
this mode must never be reused by the future HTTP download transport.

## Offline selected-path operation Q

Q carries: protocol version u8 (1), purpose u8 (0 general / 1 TLS server / 2 TLS
client), verification Unix seconds u64, name type u8 (0 none / 1 DNS / 2 IP),
name length u16, certificate count u16, name bytes, then each certificate as
DER length u32 + DER bytes. Integers use big endian. The last certificate is the
explicitly trusted anchor; the Go profile gate runs before starting the process.
At most 32 certificates and a 900 KB path are accepted by Go.

Output is V (engine version), C repeated (actual path, even after validation
failure), K (11-byte structured status), E (OpenSSL error description), Z (empty).
K contains verify success u8, exact path match u8, OpenSSL error u32, depth i32,
and name status u8 (0 not performed / 1 pass / 2 fail / 3 error). F reports a
helper/protocol error. Certificate-validation failure is a valid structured
result with a clean process exit; process errors never become successful checks.

The parent requires both native verification success and a second exact comparison
of ordered SHA-256 DER fingerprints. It also requires completion of a requested
name check. Only the selected anchor is loaded into the OpenSSL store; intermediates
are limited to the selection, with no default paths or automatic downloads. Strict
mode, auth level 2, partial-chain anchoring and root self-signature checking are
explicit. DNS names match SAN only. Revocation remains not-performed.

## Separate macOS trust helper

`macos-trust` has no input operations. It calls SecTrustSettingsCopyCertificates,
SecTrustSettingsCopyTrustSettings and SecCertificateCopyData. It neither evaluates
a certificate with SecTrust nor accesses private keys or modifies settings.

It emits D (domain u8 and OSStatus i32), C (domain u8, rule count u16, pairs of rule
result u8 + constrained flag u8, followed by DER), and Z. Domains are user 0,
admin 1, system 2. Rule results are trustRoot 1, trustAsRoot 2, deny 3,
unspecified 4, unsupported 5. Any key other than the result is conservatively
marked constrained. Domain read failure blocks automatic profile creation.

Go groups records by certificate fingerprint. Unconditional denial in any domain
blocks use. Any conditional or unsupported rule keeps the certificate unavailable
for automatic trust, with an unknown-policy reason, including when it appears as
an intermediate. TrustRoot requires a verifiable self-signature. This intentionally
under-approximates trust and does not implement Apple's usage-specific precedence.

## Container/key operation B

The input payload is: version u8 (1), operation u8 (1 create PFX, 2 inspect,
3 extract, 4 match certificate/key, 5 match CSR/key, 6 encrypt PKCS#8,
7 inspect private key); then four u16-length-prefixed
UTF-8 fields (PFX password, input-key password, output-key password, friendly name);
encrypt-output u8; selected-key count u8 and IDs u16; blob count u16; then blobs
as u32 length + bytes. Passwords reject NUL and are limited to 1024 bytes each.
All bytes, including secret fields, use the local process input stream. No
passwords, private keys or containers appear in argv/environment or metadata logs.

Create blobs are key DER, leaf DER and selected additional certificates in order.
Inspect/extract has one PFX blob. Match has key DER and certificate/CSR DER.
Go binds extraction to a SHA-256 fingerprint of the previewed container. Key IDs
are stable zero-based object ordinals in the complete depth-first bag traversal.
No selected IDs means no private keys leave the helper. Encrypt-output is off by
default; enabling it requires a non-empty password and exports encrypted PKCS#8.

Container output uses B (created PFX), C (object ID u16 + certificate DER), U
(object ID + public SPKI), L (object ID + friendlyName), A (object ID + localKeyID),
P (object ID + explicitly requested PKCS#8 key), and M (key ID u16, certificate
ID u16, comparison status u8: 0 mismatch / 1 match / 2 unknown). Matching-only
operations use M with a single match byte. V identifies the engine; Z completes
the result and still requires clean process exit. F contains a fixed error code.

No preview returns a P frame. The parent rejects unexpected private-key output,
buffers the operation to completion, and discards/clears partial secret results
on any failure. Internal secret wrappers redact formatting and refuse JSON;
these types must never be directly bound to Wails. This does not guarantee
erasure of all runtime/library copies or provide a worker memory sandbox.

The parser authenticates the PFX MAC before decrypting/enumerating safes. It visits
all supported certificate/key bags rather than relying on PKCS12_parse, which
returns only the first matching key pair. Unsupported bag types, missing MAC,
unsupported encryption and excessive MAC iteration counts fail explicitly.
Only friendlyName/localKeyID are exposed from bag attributes at this stage.
Resource bounds are 900 KB input, 64 objects, 16 keys, 256 bags, nesting depth 4,
1,000,000 MAC iterations and a 15-second operation deadline. Other KDF costs are
currently bounded by deadline, not a complete parameter/memory policy.

Creation uses AES-256-CBC and 100,000 iterations for key/certificate encryption,
with a SHA-256 MAC at 100,000 iterations. The key must pass a pairwise private-key
check and match the leaf; chain trust remains a separate verification operation.
An empty PFX password is supported and is not presented as meaningful password
protection. Matching a CSR additionally requires a valid CSR signature.

References: [handshake API](https://docs.openssl.org/3.6/man3/SSL_do_handshake/),
[BIO ownership](https://docs.openssl.org/3.6/man3/SSL_set_bio/),
[server certificate list](https://docs.openssl.org/3.6/man3/SSL_get_peer_cert_chain/),
[OCSP stapling API](https://docs.openssl.org/3.6/man3/SSL_CTX_set_tlsext_status_cb/).

Verification references: [OpenSSL store context](https://docs.openssl.org/3.6/man3/X509_STORE_CTX_new/),
[verification parameters](https://docs.openssl.org/3.6/man3/X509_VERIFY_PARAM_set_flags/),
[Apple public trust enumeration](https://developer.apple.com/documentation/security/sectrustsettingscopycertificates(_:_:)),
[Apple trust settings](https://developer.apple.com/documentation/security/sectrustsettingscopytrustsettings(_:_:_:)).

Container references: [PKCS12_create](https://docs.openssl.org/3.6/man3/PKCS12_create/),
[PKCS12_parse limitations](https://docs.openssl.org/3.6/man3/PKCS12_parse/).

## Iteration 5: PKCS#8 encryption

Container command `B`, operation `6`, uses one private-key DER blob and a
non-empty output password, with encryption flag 1 and no selected IDs. It returns
one `B` artifact containing encrypted PKCS#8 DER, followed by completion. Passwords
and keys remain inside framed local IPC. Parameters are PBES2, PBKDF2-HMAC-SHA256
(100,000 iterations) and AES-256-CBC; the integration test checks their ASN.1 OIDs
and decrypts the result to match its public key against the generated CSR.


## Iteration 6: private-key inspection

Command B, operation 7, accepts one private-key DER blob and an optional input-key password, with no selected IDs or encryption flag. The helper decodes the key, checks its private-key consistency, and returns exactly one U frame (object ID 0 + public SPKI), then Z and a clean exit. The parent rejects private output and unexpected object types/counts. The Wails response contains only a session token, filename, algorithm/size, SPKI fingerprint and encryption indicator. Original key bytes, DER and passwords stay in backend secret wrappers until close/workspace change/shutdown.
