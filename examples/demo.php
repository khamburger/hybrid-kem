<?php

// Usage: php examples/demo.php [ALG ...]
// Default: ML-KEM-1024 HQC-256 Classic-McEliece-6688128 X25519 RSA-KEM-4096

declare(strict_types=1);

require __DIR__ . '/bootstrap.php';

use HybridKem\Exception\DecryptionFailedException;
use HybridKem\HybridKem;

$algorithms = array_slice($argv, 1) ?: ['ML-KEM-1024', 'HQC-256', 'Classic-McEliece-6688128', 'X25519', 'RSA-KEM-4096'];

$t = microtime(true);
['publicKey' => $publicKey, 'privateKey' => $privateKey] = HybridKem::generateKeyPair($algorithms);
printf("Key generation: %.2fs  public key %s bytes, private key %s bytes\n",
    microtime(true) - $t, number_format(strlen($publicKey)), number_format(strlen($privateKey)));

// In a real deployment you would do this once and store the keys:
//   file_put_contents('hybrid.pub', $publicKey);
//   file_put_contents('hybrid.key', $privateKey);  // chmod 600, or keep in a secrets manager

$message = HybridKem::encrypt($publicKey, 'Attack at dawn', 'order-42');
printf("Encrypted message: %s bytes\n", number_format(strlen($message)));

echo 'Decrypted: ', HybridKem::decrypt($privateKey, $message, 'order-42'), "\n";

try {
    HybridKem::decrypt($privateKey, $message, 'order-43');
} catch (DecryptionFailedException) {
    echo "Wrong associated data rejected.\n";
}
