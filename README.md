# hybrid-kem

Hybrid public-key encryption for PHP. It combines any set of **ML-KEM**,
**HQC**, **Classic McEliece**, **X25519** and **RSA-KEM** *in parallel*:

1. Each KEM encapsulates independently against its own public key and
   produces a `(ciphertext, shared secret)` pair.
2. All shared secrets, ciphertexts and public-key hashes are hashed with
   SHA3-256 into one 256-bit key `K`.
3. The message is encrypted once with AES-256-GCM under `K`.

An attacker has to break **every** KEM to recover `K`.

> Not audited. Review it, and have it reviewed, before protecting real data.

## Requirements

- PHP ≥ 8.1 with `ffi`, `openssl` and `sodium`
- [liboqs](https://github.com/open-quantum-safe/liboqs) shared library, for
  ML-KEM, HQC and McEliece. X25519 uses libsodium and RSA-KEM uses OpenSSL,
  so neither needs liboqs.

```bash
brew install liboqs          # macOS
```

liboqs builds can leave some algorithms disabled. HQC in particular is
disabled by default in some releases. Using a disabled algorithm throws
`UnsupportedAlgorithmException`. To get everything, build liboqs from source
with `-DBUILD_SHARED_LIBS=ON` and the algorithms you need enabled
(e.g. `-DOQS_ENABLE_KEM_HQC=ON`).

The library looks for liboqs in the usual Homebrew and Linux paths. Override
with the `LIBOQS_PATH` environment variable or
`HybridKem\Kem\Liboqs::setLibraryPath('/path/to/liboqs.so')`.

**FFI and web servers:** PHP's default `ffi.enable=preload` allows FFI in the
CLI only. Under PHP-FPM or Apache, set `ffi.enable=true`, or preload the
library (`opcache.preload` + `FFI::load`).

## Usage

```php
use HybridKem\HybridKem;
use HybridKem\Exception\DecryptionFailedException;

// Once: generate and store your static key pair.
['publicKey' => $pub, 'privateKey' => $priv] = HybridKem::generateKeyPair([
    'ML-KEM-1024',
    'HQC-256',
    'Classic-McEliece-6688128',
    'X25519',
    'RSA-KEM-4096',
]);

// Encrypt with the public key. Associated data is optional; it is
// authenticated but not encrypted, and must match on decryption.
$ciphertext = HybridKem::encrypt($pub, $plaintext, 'record-id-123');

// Decrypt with the private key.
try {
    $plaintext = HybridKem::decrypt($priv, $ciphertext, 'record-id-123');
} catch (DecryptionFailedException) {
    // Tampered, truncated, wrong key or wrong associated data:
    // deliberately indistinguishable.
}
```

Keys and messages are binary strings; base64-encode them if you need text.

### Algorithm names

| Family | Names |
|---|---|
| ML-KEM | `ML-KEM-512`, `ML-KEM-768`, `ML-KEM-1024` |
| HQC | `HQC-128`, `HQC-192`, `HQC-256` |
| Classic McEliece | `Classic-McEliece-{348864,460896,6688128,6960119,8192128}` with optional `f` suffix |
| X25519 | `X25519` |
| RSA-KEM | `RSA-KEM-<bits>`, minimum 3072 |

Components are combined in the order given at key generation. The order is
stored in the key, so it is always consistent.

## Formats

`lp(x)` = 4-byte big-endian length followed by `x`.

```
Public key : "HYBK" 0x01 0x01 n  { lp(name) lp(pk) }*n
Private key: "HYBK" 0x01 0x02 n  { lp(name) lp(pk) lp(sk) }*n
Message    : "HYBM" 0x01 n { lp(kem_ct) }*n  aes_gcm_ciphertext  tag[16]

K   = SHA3-256("hybrid-kem/v1" || { lp(name) lp(ss) lp(kem_ct) lp(SHA3-256(pk)) }*n)
AD  = message header (everything before the AES ciphertext) || caller's associated data
AES-256-GCM with key K and a 12-byte all-zero nonce
```

The zero nonce is safe because `K` is fresh for every message. Each
encryption uses new KEM randomness, so a key/nonce pair is never reused.

X25519 follows the DHKEM pattern. The KEM ciphertext is a fresh ephemeral
public key, and `ss = SHA3-256("X25519-KEM/v1" || DH || ct || pk)`. A
low-order point gets implicit rejection, the same as the other KEMs.

RSA-KEM encrypts a random `r` (with a leading zero byte, so `r < n`) with raw
RSA and sets `ss = SHA3-256("RSA-KEM/v1" || r)`. It uses no padding, so it
has no padding oracle.

## Security notes

- **Uniform failures.** Decryption decapsulates every component even if
  one fails, and every failure throws the same `DecryptionFailedException`.
  ML-KEM, HQC and McEliece use implicit rejection in liboqs, and RSA-KEM
  imitates it. This hides which component was tampered with. It is not a
  constant-time guarantee: RSA rejection of an out-of-range ciphertext takes
  a different code path.
- **Static key, no forward secrecy.** Anyone who obtains the private key can
  decrypt every message, past and future. Protect it (file permissions, a
  secrets manager or HSM, an encrypted backup).
- **Memory hygiene is best effort.** Secrets are wiped with
  `sodium_memzero` / `OQS_MEM_cleanse`, but PHP may copy strings internally.
- **Sizes.** Classic McEliece 6688128 has a ~1 MB public key and takes
  seconds to generate, which is fine for a static key. It adds only ~200
  bytes per message. ML-KEM-1024 adds ~1.6 KB, HQC-256 ~14 KB, X25519 32
  bytes and RSA-4096 512 bytes.
- **X25519 and RSA are classical only.** A large quantum computer breaks
  both (Shor's algorithm). They hedge against a break of the post-quantum
  algorithms, and X25519 does it cheaply: a 32-byte key and ciphertext, and
  very fast.
- The symmetric layer (SHA3-256, AES-256-GCM) is shared by every
  combination, so it is a single point of failure.

## Testing

```bash
php tests/smoke.php                                  # X25519 + RSA, no liboqs needed
php tests/smoke.php ML-KEM-1024 HQC-256 Classic-McEliece-6688128 X25519 RSA-KEM-4096
php examples/demo.php                                # all five
```
