<?php

declare(strict_types=1);

namespace HybridKem\Kem;

/**
 * A key encapsulation mechanism.
 *
 * encapsulate() picks a random secret, encrypts it under the public key
 * (that encryption is the "ciphertext"), and returns the ciphertext together
 * with a shared secret derived from the random value. decapsulate() recovers
 * the same shared secret from the ciphertext using the secret key.
 */
interface Kem
{
    /** Canonical algorithm name, e.g. "ML-KEM-768" or "RSA-KEM-4096". */
    public function name(): string;

    /** @return array{0: string, 1: string} [publicKey, secretKey] */
    public function generateKeyPair(): array;

    /** @return array{0: string, 1: string} [ciphertext, sharedSecret] */
    public function encapsulate(string $publicKey): array;

    /**
     * Implementations use implicit rejection: an invalid but well-formed
     * ciphertext yields a pseudorandom secret instead of an error.
     */
    public function decapsulate(string $secretKey, string $ciphertext): string;
}
