<?php

declare(strict_types=1);

namespace HybridKem;

use HybridKem\Exception\DecryptionFailedException;
use HybridKem\Exception\HybridKemException;
use HybridKem\Kem\KemFactory;

/**
 * Hybrid public-key encryption: several KEMs run in parallel, their shared
 * secrets are combined into one AES-256-GCM key, and the message is encrypted
 * once under that key. An attacker must break every KEM to learn the key.
 *
 * Combiner:
 *   K = SHA3-256("hybrid-kem/v1" || for each component i, in key order:
 *         lp(name_i) || lp(ss_i) || lp(ct_i) || lp(SHA3-256(pk_i)))
 *   where lp(x) = uint32_be(len(x)) || x
 *
 * Public key : "HYBK" 0x01 0x01 n  { lp(name) lp(pk) }*n
 * Private key: "HYBK" 0x01 0x02 n  { lp(name) lp(pk) lp(sk) }*n
 * Message    : "HYBM" 0x01 n { lp(ct) }*n  aes_gcm_ciphertext  tag(16)
 *
 * The AEAD associated data is the message header (everything before the AES
 * ciphertext) followed by the caller's optional associated data.
 */
final class HybridKem
{
    private const KEY_MAGIC = 'HYBK';
    private const MSG_MAGIC = 'HYBM';
    private const VERSION = "\x01";
    private const TYPE_PUBLIC = 1;
    private const TYPE_PRIVATE = 2;
    private const COMBINER_LABEL = 'hybrid-kem/v1';
    private const CIPHER = 'aes-256-gcm';
    private const TAG_LENGTH = 16;
    private const MAX_COMPONENTS = 8;

    /**
     * Generate a hybrid key pair.
     *
     * @param list<string> $algorithms e.g. ['ML-KEM-1024', 'HQC-256', 'Classic-McEliece-6688128', 'X25519', 'RSA-KEM-4096']
     * @return array{publicKey: string, privateKey: string} binary-encoded keys
     */
    public static function generateKeyPair(array $algorithms): array
    {
        $algorithms = array_values($algorithms);
        if ($algorithms === [] || count($algorithms) > self::MAX_COMPONENTS) {
            throw new HybridKemException('Use between 1 and ' . self::MAX_COMPONENTS . ' algorithms.');
        }
        if (count(array_unique($algorithms)) !== count($algorithms)) {
            throw new HybridKemException('Each algorithm may appear only once.');
        }

        $count = Wire::u8(count($algorithms));
        $public = self::KEY_MAGIC . self::VERSION . Wire::u8(self::TYPE_PUBLIC) . $count;
        $private = self::KEY_MAGIC . self::VERSION . Wire::u8(self::TYPE_PRIVATE) . $count;

        foreach ($algorithms as $name) {
            [$pk, $sk] = KemFactory::create($name)->generateKeyPair();
            $public .= Wire::lp($name) . Wire::lp($pk);
            $private .= Wire::lp($name) . Wire::lp($pk) . Wire::lp($sk);
            self::wipe($sk);
        }

        return ['publicKey' => $public, 'privateKey' => $private];
    }

    /** Derive the public key from a private key. */
    public static function publicKeyFromPrivateKey(string $privateKey): string
    {
        $components = self::parseKey($privateKey, self::TYPE_PRIVATE);
        $public = self::KEY_MAGIC . self::VERSION . Wire::u8(self::TYPE_PUBLIC) . Wire::u8(count($components));
        foreach ($components as [$name, $pk]) {
            $public .= Wire::lp($name) . Wire::lp($pk);
        }
        return $public;
    }

    /** List the algorithm names in a public or private key, in order. */
    public static function algorithms(string $key): array
    {
        $type = strlen($key) > 5 ? ord($key[5]) : 0;
        return array_column(self::parseKey($key, $type), 0);
    }

    public static function encrypt(string $publicKey, string $plaintext, string $associatedData = ''): string
    {
        $components = self::parseKey($publicKey, self::TYPE_PUBLIC);

        $header = self::MSG_MAGIC . self::VERSION . Wire::u8(count($components));
        $combinerInput = self::COMBINER_LABEL;
        foreach ($components as [$name, $pk]) {
            [$ct, $ss] = KemFactory::create($name)->encapsulate($pk);
            $header .= Wire::lp($ct);
            $combinerInput .= Wire::lp($name) . Wire::lp($ss) . Wire::lp($ct) . Wire::lp(hash('sha3-256', $pk, true));
            self::wipe($ss);
        }

        $key = hash('sha3-256', $combinerInput, true);
        self::wipe($combinerInput);

        $ciphertext = openssl_encrypt(
            $plaintext, self::CIPHER, $key, OPENSSL_RAW_DATA, self::nonce(), $tag,
            $header . $associatedData, self::TAG_LENGTH
        );
        self::wipe($key);
        if ($ciphertext === false) {
            throw new HybridKemException('AES-256-GCM encryption failed.');
        }

        return $header . $ciphertext . $tag;
    }

    /** @throws DecryptionFailedException for every kind of failure */
    public static function decrypt(string $privateKey, string $message, string $associatedData = ''): string
    {
        // Problems with the caller's own key are configuration errors, not
        // attacker-controlled, so those are reported normally.
        $components = self::parseKey($privateKey, self::TYPE_PRIVATE);

        try {
            $reader = new Wire($message);
            $reader->expect(self::MSG_MAGIC . self::VERSION);
            if ($reader->readU8() !== count($components)) {
                throw new HybridKemException('Component count mismatch.');
            }
            $ciphertexts = [];
            foreach ($components as $_) {
                $ciphertexts[] = $reader->readLp();
            }
            $headerLength = $reader->offset();
            $body = $reader->rest();
        } catch (HybridKemException) {
            throw new DecryptionFailedException();
        }
        if (strlen($body) < self::TAG_LENGTH) {
            throw new DecryptionFailedException();
        }

        // Decapsulate every component even if one fails, so that a failure
        // in one component looks exactly like an AEAD failure.
        $combinerInput = self::COMBINER_LABEL;
        foreach ($components as $i => [$name, $pk, $sk]) {
            try {
                $ss = KemFactory::create($name)->decapsulate($sk, $ciphertexts[$i]);
            } catch (\Throwable) {
                $ss = random_bytes(32);
            }
            $combinerInput .= Wire::lp($name) . Wire::lp($ss) . Wire::lp($ciphertexts[$i]) . Wire::lp(hash('sha3-256', $pk, true));
            self::wipe($ss);
        }

        $key = hash('sha3-256', $combinerInput, true);
        self::wipe($combinerInput);

        $plaintext = openssl_decrypt(
            substr($body, 0, -self::TAG_LENGTH), self::CIPHER, $key, OPENSSL_RAW_DATA, self::nonce(),
            substr($body, -self::TAG_LENGTH), substr($message, 0, $headerLength) . $associatedData
        );
        self::wipe($key);

        if ($plaintext === false) {
            throw new DecryptionFailedException();
        }
        return $plaintext;
    }

    /** @return list<array{0: string, 1: string, 2?: string}> [name, pk, sk?] */
    private static function parseKey(string $key, int $expectedType): array
    {
        $reader = new Wire($key);
        $reader->expect(self::KEY_MAGIC . self::VERSION);
        $type = $reader->readU8();
        if ($type !== $expectedType) {
            throw new HybridKemException($expectedType === self::TYPE_PUBLIC
                ? 'Expected a hybrid public key.' : 'Expected a hybrid private key.');
        }
        $count = $reader->readU8();
        if ($count < 1 || $count > self::MAX_COMPONENTS) {
            throw new HybridKemException('Invalid component count.');
        }
        $components = [];
        for ($i = 0; $i < $count; $i++) {
            $component = [$reader->readLp(), $reader->readLp()];
            if ($type === self::TYPE_PRIVATE) {
                $component[] = $reader->readLp();
            }
            $components[] = $component;
        }
        $reader->finish();
        return $components;
    }

    /**
     * The AES key is fresh for every message (new KEM randomness each time),
     * so a fixed nonce is safe: a (key, nonce) pair is never reused.
     */
    private static function nonce(): string
    {
        return str_repeat("\x00", 12);
    }

    /** Best effort: PHP may already have copied the string elsewhere. */
    private static function wipe(string &$secret): void
    {
        if (function_exists('sodium_memzero')) {
            sodium_memzero($secret);
        } else {
            $secret = '';
        }
    }
}
