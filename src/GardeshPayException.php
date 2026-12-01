<?php

declare(strict_types=1);

namespace GardeshPay;

use RuntimeException;

final class GardeshPayException extends RuntimeException
{
    public function __construct(
        string $message,
        public readonly int $status,
        public readonly ?string $code = null,
        public readonly ?string $correlationId = null,
        /** @var array<string, mixed>|null */
        public readonly ?array $problem = null,
        public readonly ?string $bodyText = null
    ) {
        parent::__construct($message, $status);
    }
}
