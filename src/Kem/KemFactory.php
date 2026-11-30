<?php

declare(strict_types=1);

namespace HybridKem\Kem;

use HybridKem\Exception\UnsupportedAlgorithmException;

/** Turns an algorithm name into a Kem instance. */
final class KemFactory
{
    private const OQS_PATTERN = '/^(ML-KEM-(512|768|1024)|HQC-(128|192|256)|Classic-McEliece-(348864|460896|6688128|6960119|8192128)f?)$/';
    private const RSA_PATTERN = '/^RSA-KEM-(\d{4,5})$/';

    public static function create(string $name): Kem
    {
        if (preg_match(self::RSA_PATTERN, $name, $m)) {
            return new RsaKem((int) $m[1]);
        }
        if ($name === 'X25519') {
            return new X25519Kem();
        }
        if (preg_match(self::OQS_PATTERN, $name)) {
            return new OqsKem($name);
        }
        throw new UnsupportedAlgorithmException(
            "Unknown algorithm \"$name\". Use ML-KEM-*, HQC-*, Classic-McEliece-*, X25519 or RSA-KEM-<bits>."
        );
    }
}
