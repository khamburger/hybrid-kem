<?php

declare(strict_types=1);

namespace HybridKem\Kem;

use HybridKem\Exception\HybridKemException;
use OpenSSLAsymmetricKey;

/**
 * RSA-KEM: encrypt a random value r with raw RSA and hash r into the shared
 * secret. This is the KEM form of RSA, so there is no padding to get wrong
 * and no padding oracle.
 *
 * r is (modulus length - 1) random bytes with a leading zero byte, which
 * guarantees r < n. Keys are stored as PEM.
 */
final class RsaKem implements Kem
{
    private const MIN_BITS = 3072;

    public function __construct(private readonly int $bits)
    {
        if ($bits < self::MIN_BITS || $bits % 8 !== 0) {
            throw new HybridKemException('RSA-KEM needs a modulus of at least ' . self::MIN_BITS . ' bits, a multiple of 8.');
        }
    }

    public function name(): string
    {
        return "RSA-KEM-{$this->bits}";
    }

    public function generateKeyPair(): array
    {
        $key = openssl_pkey_new([
            'private_key_type' => OPENSSL_KEYTYPE_RSA,
            'private_key_bits' => $this->bits,
        ]);
        if ($key === false || !openssl_pkey_export($key, $secretPem)) {
            throw new HybridKemException('RSA key generation failed: ' . self::drainErrors());
        }
        $publicPem = openssl_pkey_get_details($key)['key'];
        return [$publicPem, $secretPem];
    }

    public function encapsulate(string $publicKey): array
    {
        $key = openssl_pkey_get_public($publicKey);
        if ($key === false) {
            throw new HybridKemException('Invalid RSA public key.');
        }
        $this->checkSize($key);

        $r = "\x00" . random_bytes(intdiv($this->bits, 8) - 1);
        if (!openssl_public_encrypt($r, $ciphertext, $key, OPENSSL_NO_PADDING)) {
            throw new HybridKemException('RSA encapsulation failed: ' . self::drainErrors());
        }
        return [$ciphertext, self::deriveSecret($r)];
    }

    public function decapsulate(string $secretKey, string $ciphertext): string
    {
        $key = openssl_pkey_get_private($secretKey);
        if ($key === false) {
            throw new HybridKemException('Invalid RSA private key.');
        }
        $this->checkSize($key);

        if (strlen($ciphertext) === intdiv($this->bits, 8)
            && openssl_private_decrypt($ciphertext, $r, $key, OPENSSL_NO_PADDING)) {
            return self::deriveSecret($r);
        }
        // Implicit rejection: a ciphertext >= n gets a pseudorandom secret
        // tied to this key, the same way ML-KEM and McEliece behave.
        self::drainErrors();
        return hash('sha3-256', 'RSA-KEM/reject' . hash('sha3-256', $secretKey, true) . $ciphertext, true);
    }

    private static function deriveSecret(string $r): string
    {
        return hash('sha3-256', 'RSA-KEM/v1' . $r, true);
    }

    private function checkSize(OpenSSLAsymmetricKey $key): void
    {
        $details = openssl_pkey_get_details($key);
        if ($details === false || $details['type'] !== OPENSSL_KEYTYPE_RSA || $details['bits'] !== $this->bits) {
            throw new HybridKemException("Key is not a {$this->bits}-bit RSA key.");
        }
    }

    private static function drainErrors(): string
    {
        $errors = [];
        while (($e = openssl_error_string()) !== false) {
            $errors[] = $e;
        }
        return implode('; ', $errors);
    }
}
