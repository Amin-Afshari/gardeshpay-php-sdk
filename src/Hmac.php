<?php

declare(strict_types=1);

namespace GardeshPay;

/**
 * Request signing helpers for the GardeshPay Merchant API.
 *
 * Canonical string: {@code METHOD\nPATH?QUERY\nTIMESTAMP\nNONCE\nSHA256_HEX(body)}
 * Signature header: Base64(HMAC-SHA256(secret, canonical))
 */
final class Hmac
{
    public static function sha256Hex(string $body): string
    {
        return hash('sha256', $body);
    }

    public static function merchantCanonical(
        string $method,
        string $pathWithQuery,
        string $timestamp,
        string $nonce,
        string $bodySha256Hex
    ): string {
        return implode("\n", [
            strtoupper($method),
            $pathWithQuery,
            $timestamp,
            $nonce,
            $bodySha256Hex,
        ]);
    }

    public static function hmacSha256Base64(string $secret, string $canonical): string
    {
        return base64_encode(hash_hmac('sha256', $canonical, $secret, true));
    }

    public static function hmacSha256Hex(string $secret, string $message): string
    {
        return hash_hmac('sha256', $message, $secret);
    }

    public static function signMerchantRequest(
        string $secret,
        string $method,
        string $pathWithQuery,
        string $timestamp,
        string $nonce,
        string $body
    ): string {
        $canonical = self::merchantCanonical(
            $method,
            $pathWithQuery,
            $timestamp,
            $nonce,
            self::sha256Hex($body)
        );

        return self::hmacSha256Base64($secret, $canonical);
    }

    public static function newNonce(): string
    {
        return 'n-' . self::uuidV4();
    }

    public static function newIdempotencyKey(): string
    {
        return self::uuidV4();
    }

    public static function unixSeconds(?int $now = null): string
    {
        return (string) ($now ?? time());
    }

    public static function uuidV4(): string
    {
        $bytes = random_bytes(16);
        $bytes[6] = chr((ord($bytes[6]) & 0x0f) | 0x40);
        $bytes[8] = chr((ord($bytes[8]) & 0x3f) | 0x80);

        $hex = bin2hex($bytes);

        return sprintf(
            '%s-%s-%s-%s-%s',
            substr($hex, 0, 8),
            substr($hex, 8, 4),
            substr($hex, 12, 4),
            substr($hex, 16, 4),
            substr($hex, 20, 12)
        );
    }

    /** Constant-time hex compare. */
    public static function safeEqualHex(string $a, string $b): bool
    {
        if (strlen($a) !== strlen($b)) {
            return false;
        }

        return hash_equals($a, $b);
    }
}
