<?php

declare(strict_types=1);

namespace HybridKem\Kem;

use HybridKem\Exception\HybridKemException;
use SodiumException;

/**
 * X25519 as a KEM (the DHKEM pattern): the ciphertext is a fresh ephemeral
 * public key, and the shared secret hashes the Diffie-Hellman result
 * together with both public keys.
 *
 *   ct = X25519(esk, 9)                       ephemeral public key, 32 bytes
 *   ss = SHA3-256("X25519-KEM/v1" || X25519(esk, pk) || ct || pk)
 *
 * Hashing ct and pk into ss binds the secret to this exact ciphertext. Without
 * that, X25519 ignores the top bit of a public key, so a modified ciphertext
 * could decapsulate to the same secret.
 *
 * Secret keys are stored as the 32-byte scalar; public keys as 32 bytes.
 */
final class X25519Kem implements Kem
{
    private const LENGTH = SODIUM_CRYPTO_SCALARMULT_BYTES;

    public function __construct()
    {
        if (!extension_loaded('sodium')) {
            throw new HybridKemException('X25519 requires the PHP sodium extension.');
        }
    }

    public function name(): string
    {
        return 'X25519';
    }

    public function generateKeyPair(): array
    {
        $sk = random_bytes(self::LENGTH);
        return [sodium_crypto_scalarmult_base($sk), $sk];
    }

    public function encapsulate(string $publicKey): array
    {
        $this->expectLength($publicKey, 'public key');
        $esk = random_bytes(self::LENGTH);
        try {
            $ct = sodium_crypto_scalarmult_base($esk);
            // Throws on an all-zero result, i.e. a low-order public key.
            $dh = sodium_crypto_scalarmult($esk, $publicKey);
        } catch (SodiumException) {
            throw new HybridKemException('Invalid X25519 public key.');
        } finally {
            sodium_memzero($esk);
        }
        $ss = self::deriveSecret($dh, $ct, $publicKey);
        sodium_memzero($dh);
        return [$ct, $ss];
    }

    public function decapsulate(string $secretKey, string $ciphertext): string
    {
        $this->expectLength($secretKey, 'secret key');
        $this->expectLength($ciphertext, 'ciphertext');
        $publicKey = sodium_crypto_scalarmult_base($secretKey);
        try {
            $dh = sodium_crypto_scalarmult($secretKey, $ciphertext);
        } catch (SodiumException) {
            // Implicit rejection for a low-order ciphertext, like the other KEMs.
            return hash('sha3-256', 'X25519-KEM/reject' . hash('sha3-256', $secretKey, true) . $ciphertext, true);
        }
        $ss = self::deriveSecret($dh, $ciphertext, $publicKey);
        sodium_memzero($dh);
        return $ss;
    }

    private static function deriveSecret(string $dh, string $ct, string $pk): string
    {
        return hash('sha3-256', 'X25519-KEM/v1' . $dh . $ct . $pk, true);
    }

    private function expectLength(string $data, string $what): void
    {
        if (strlen($data) !== self::LENGTH) {
            throw new HybridKemException('X25519: ' . $what . ' must be ' . self::LENGTH . ' bytes.');
        }
    }
}
