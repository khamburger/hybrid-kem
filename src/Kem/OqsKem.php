<?php

declare(strict_types=1);

namespace HybridKem\Kem;

use FFI;
use FFI\CData;
use HybridKem\Exception\HybridKemException;
use HybridKem\Exception\UnsupportedAlgorithmException;

/** ML-KEM, HQC and Classic McEliece, provided by liboqs. */
final class OqsKem implements Kem
{
    private const OQS_SUCCESS = 0;

    private FFI $ffi;
    private CData $kem;
    private int $pkLen;
    private int $skLen;
    private int $ctLen;
    private int $ssLen;

    public function __construct(private readonly string $algorithm)
    {
        $this->ffi = Liboqs::ffi();
        if ($this->ffi->OQS_KEM_alg_is_enabled($algorithm) !== 1) {
            throw new UnsupportedAlgorithmException(
                "$algorithm is not enabled in this liboqs build (rebuild liboqs with it enabled)."
            );
        }
        $kem = $this->ffi->OQS_KEM_new($algorithm);
        if ($kem === null || FFI::isNull($kem)) {
            throw new UnsupportedAlgorithmException("liboqs could not instantiate $algorithm.");
        }
        $this->kem = $kem;
        $this->pkLen = $kem->length_public_key;
        $this->skLen = $kem->length_secret_key;
        $this->ctLen = $kem->length_ciphertext;
        $this->ssLen = $kem->length_shared_secret;
    }

    public function __destruct()
    {
        $this->ffi->OQS_KEM_free($this->kem);
    }

    public function name(): string
    {
        return $this->algorithm;
    }

    public function generateKeyPair(): array
    {
        $pk = $this->ffi->new("uint8_t[{$this->pkLen}]");
        $sk = $this->ffi->new("uint8_t[{$this->skLen}]");
        try {
            $this->check($this->ffi->OQS_KEM_keypair($this->kem, $pk, $sk), 'key generation');
            return [FFI::string($pk, $this->pkLen), FFI::string($sk, $this->skLen)];
        } finally {
            $this->ffi->OQS_MEM_cleanse($sk, $this->skLen);
        }
    }

    public function encapsulate(string $publicKey): array
    {
        $this->expectLength($publicKey, $this->pkLen, 'public key');
        $pk = $this->buffer($publicKey);
        $ct = $this->ffi->new("uint8_t[{$this->ctLen}]");
        $ss = $this->ffi->new("uint8_t[{$this->ssLen}]");
        try {
            $this->check($this->ffi->OQS_KEM_encaps($this->kem, $ct, $ss, $pk), 'encapsulation');
            return [FFI::string($ct, $this->ctLen), FFI::string($ss, $this->ssLen)];
        } finally {
            $this->ffi->OQS_MEM_cleanse($ss, $this->ssLen);
        }
    }

    public function decapsulate(string $secretKey, string $ciphertext): string
    {
        $this->expectLength($secretKey, $this->skLen, 'secret key');
        $this->expectLength($ciphertext, $this->ctLen, 'ciphertext');
        $sk = $this->buffer($secretKey);
        $ct = $this->buffer($ciphertext);
        $ss = $this->ffi->new("uint8_t[{$this->ssLen}]");
        try {
            $this->check($this->ffi->OQS_KEM_decaps($this->kem, $ss, $ct, $sk), 'decapsulation');
            return FFI::string($ss, $this->ssLen);
        } finally {
            $this->ffi->OQS_MEM_cleanse($ss, $this->ssLen);
            $this->ffi->OQS_MEM_cleanse($sk, $this->skLen);
        }
    }

    private function buffer(string $data): CData
    {
        $len = strlen($data);
        $buf = $this->ffi->new("uint8_t[$len]");
        FFI::memcpy($buf, $data, $len);
        return $buf;
    }

    private function expectLength(string $data, int $expected, string $what): void
    {
        if (strlen($data) !== $expected) {
            throw new HybridKemException("{$this->algorithm}: $what must be $expected bytes.");
        }
    }

    private function check(int $status, string $operation): void
    {
        if ($status !== self::OQS_SUCCESS) {
            throw new HybridKemException("{$this->algorithm}: $operation failed.");
        }
    }
}
