<?php

declare(strict_types=1);

// Use Composer's autoloader when installed, else a minimal PSR-4 fallback.
$composer = __DIR__ . '/../vendor/autoload.php';
if (is_file($composer)) {
    require $composer;
} else {
    spl_autoload_register(static function (string $class): void {
        if (str_starts_with($class, 'HybridKem\\')) {
            $file = __DIR__ . '/../src/' . str_replace('\\', '/', substr($class, 10)) . '.php';
            if (is_file($file)) {
                require $file;
            }
        }
    });
}
