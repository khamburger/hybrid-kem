<?php

declare(strict_types=1);

namespace HybridKem\Exception;

/**
 * Thrown for every decryption failure: a malformed message, a tampered KEM
 * ciphertext, a wrong key or a failed AEAD tag. The message never says which
 * one, so callers can't build an oracle that tells the components apart.
 */
final class DecryptionFailedException extends HybridKemException
{
    public function __construct()
    {
        parent::__construct('Decryption failed.');
    }
}
