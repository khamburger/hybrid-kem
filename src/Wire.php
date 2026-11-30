<?php

declare(strict_types=1);

namespace HybridKem;

use HybridKem\Exception\HybridKemException;

/**
 * Binary encoding helpers: big-endian lengths, length-prefixed strings,
 * and a reader that rejects truncated or trailing data.
 *
 * @internal
 */
final class Wire
{
    private int $offset = 0;

    public function __construct(private readonly string $data)
    {
    }

    public static function u8(int $value): string
    {
        return pack('C', $value);
    }

    public static function lp(string $bytes): string
    {
        return pack('N', strlen($bytes)) . $bytes;
    }

    public function expect(string $bytes): void
    {
        if ($this->read(strlen($bytes)) !== $bytes) {
            throw new HybridKemException('Unexpected header.');
        }
    }

    public function readU8(): int
    {
        return unpack('C', $this->read(1))[1];
    }

    public function readLp(): string
    {
        return $this->read(unpack('N', $this->read(4))[1]);
    }

    public function offset(): int
    {
        return $this->offset;
    }

    public function rest(): string
    {
        $rest = substr($this->data, $this->offset);
        $this->offset = strlen($this->data);
        return $rest;
    }

    public function finish(): void
    {
        if ($this->offset !== strlen($this->data)) {
            throw new HybridKemException('Trailing data.');
        }
    }

    private function read(int $length): string
    {
        if ($length > strlen($this->data) - $this->offset) {
            throw new HybridKemException('Truncated data.');
        }
        $bytes = substr($this->data, $this->offset, $length);
        $this->offset += $length;
        return $bytes;
    }
}
