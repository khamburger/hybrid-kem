<?php

declare(strict_types=1);

namespace HybridKem\Kem;

use FFI;
use HybridKem\Exception\HybridKemException;

/**
 * Loads liboqs (https://openquantumsafe.org) through PHP FFI.
 *
 * Only the leading fields of OQS_KEM are declared. We only ever read them
 * through a pointer returned by liboqs, never allocate the struct, so this
 * stays correct across liboqs versions that append fields to the struct.
 */
final class Liboqs
{
    private const CDEF = <<<'C'
        typedef int OQS_STATUS;
        typedef struct OQS_KEM {
            const char *method_name;
            const char *alg_version;
            uint8_t claimed_nist_level;
            bool ind_cca;
            size_t length_public_key;
            size_t length_secret_key;
            size_t length_ciphertext;
            size_t length_shared_secret;
        } OQS_KEM;
        void OQS_init(void);
        int OQS_KEM_alg_is_enabled(const char *method_name);
        OQS_KEM *OQS_KEM_new(const char *method_name);
        void OQS_KEM_free(OQS_KEM *kem);
        OQS_STATUS OQS_KEM_keypair(const OQS_KEM *kem, uint8_t *public_key, uint8_t *secret_key);
        OQS_STATUS OQS_KEM_encaps(const OQS_KEM *kem, uint8_t *ciphertext, uint8_t *shared_secret, const uint8_t *public_key);
        OQS_STATUS OQS_KEM_decaps(const OQS_KEM *kem, uint8_t *shared_secret, const uint8_t *ciphertext, const uint8_t *secret_key);
        void OQS_MEM_cleanse(void *ptr, size_t len);
        C;

    private const DEFAULT_PATHS = [
        '/opt/homebrew/lib/liboqs.dylib',
        '/usr/local/lib/liboqs.dylib',
        'liboqs.dylib',
        '/usr/local/lib/liboqs.so',
        '/usr/lib/x86_64-linux-gnu/liboqs.so',
        '/usr/lib/aarch64-linux-gnu/liboqs.so',
        'liboqs.so',
    ];

    private static ?FFI $ffi = null;
    private static ?string $path = null;

    /** Set the liboqs shared-library path explicitly (before first use). */
    public static function setLibraryPath(string $path): void
    {
        if (self::$ffi !== null) {
            throw new HybridKemException('liboqs is already loaded.');
        }
        self::$path = $path;
    }

    public static function ffi(): FFI
    {
        if (self::$ffi !== null) {
            return self::$ffi;
        }
        if (!extension_loaded('ffi')) {
            throw new HybridKemException('The PHP FFI extension is required.');
        }

        $env = getenv('LIBOQS_PATH');
        $candidates = self::$path !== null ? [self::$path]
            : ($env !== false && $env !== '' ? [$env] : self::DEFAULT_PATHS);

        $errors = [];
        foreach ($candidates as $candidate) {
            try {
                $ffi = FFI::cdef(self::CDEF, $candidate);
                $ffi->OQS_init();
                return self::$ffi = $ffi;
            } catch (\FFI\Exception $e) {
                $errors[] = "$candidate: {$e->getMessage()}";
            }
        }
        throw new HybridKemException(
            "Could not load liboqs. Set LIBOQS_PATH or call Liboqs::setLibraryPath().\n" . implode("\n", $errors)
        );
    }
}
