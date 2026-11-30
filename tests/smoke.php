<?php

// Usage: php tests/smoke.php [ALG ...]   (defaults to X25519 + RSA, which need no liboqs)

declare(strict_types=1);

require __DIR__ . '/../examples/bootstrap.php';

use HybridKem\Exception\DecryptionFailedException;
use HybridKem\Exception\HybridKemException;
use HybridKem\HybridKem;

$algorithms = array_slice($argv, 1) ?: ['X25519', 'RSA-KEM-3072'];
$failures = 0;

function check(string $label, bool $ok): void
{
    global $failures;
    echo ($ok ? 'PASS' : 'FAIL'), "  $label\n";
    $failures += $ok ? 0 : 1;
}

function rejects(callable $fn): bool
{
    try {
        $fn();
        return false;
    } catch (DecryptionFailedException) {
        return true;
    }
}

echo 'Algorithms: ', implode(', ', $algorithms), "\n";
['publicKey' => $pub, 'privateKey' => $priv] = HybridKem::generateKeyPair($algorithms);
['privateKey' => $otherPriv] = HybridKem::generateKeyPair($algorithms);

check('algorithms() lists the components in order', HybridKem::algorithms($pub) === $algorithms);
check('public key derivable from private key', HybridKem::publicKeyFromPrivateKey($priv) === $pub);

foreach (['', 'hello', random_bytes(100000)] as $pt) {
    $msg = HybridKem::encrypt($pub, $pt, 'ad');
    check('round trip, ' . strlen($pt) . ' bytes', HybridKem::decrypt($priv, $msg, 'ad') === $pt);
}

$msg = HybridKem::encrypt($pub, 'secret', 'ad');
check('two encryptions differ', $msg !== HybridKem::encrypt($pub, 'secret', 'ad'));
check('wrong associated data rejected', rejects(fn () => HybridKem::decrypt($priv, $msg, 'AD')));
check('wrong private key rejected', rejects(fn () => HybridKem::decrypt($otherPriv, $msg, 'ad')));
check('truncated message rejected', rejects(fn () => HybridKem::decrypt($priv, substr($msg, 0, -1), 'ad')));
check('empty message rejected', rejects(fn () => HybridKem::decrypt($priv, '', 'ad')));

// Flip one bit inside each component's KEM ciphertext and in the AES body.
$offset = 6; // "HYBM" + version + count
foreach ($algorithms as $name) {
    $len = unpack('N', substr($msg, $offset, 4))[1];
    $tampered = $msg;
    $pos = $offset + 4 + intdiv($len, 2);
    $tampered[$pos] = chr(ord($tampered[$pos]) ^ 0x01);
    check("tampered $name ciphertext rejected", rejects(fn () => HybridKem::decrypt($priv, $tampered, 'ad')));
    $offset += 4 + $len;
}
$tampered = $msg;
$tampered[$offset] = chr(ord($tampered[$offset]) ^ 0x01);
check('tampered AES ciphertext rejected', rejects(fn () => HybridKem::decrypt($priv, $tampered, 'ad')));

try {
    HybridKem::encrypt($priv, 'x');
    check('private key refused for encryption', false);
} catch (HybridKemException) {
    check('private key refused for encryption', true);
}

echo $failures === 0 ? "\nAll checks passed.\n" : "\n$failures check(s) failed.\n";
exit($failures === 0 ? 0 : 1);
