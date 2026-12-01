<?php

declare(strict_types=1);

namespace GardeshPay;

/**
 * Webhook signature verification for GardeshPay delivery notifications.
 *
 * Accepts {@code X-PayGate-Signature} / {@code X-PayGate-Timestamp}
 * and the compact {@code X-PG365-Signature: t=…,v1=…} form.
 */
final class Webhook
{
    /**
     * @param array<string, string|list<string>|null> $headers
     * @return array{ok: true, timestamp: string, eventType?: string}|array{ok: false, reason: string}
     */
    public static function verify(
        string $secret,
        string $rawBody,
        array $headers,
        int $skewSeconds = 300,
        ?int $nowSeconds = null
    ): array {
        $now = $nowSeconds ?? time();

        $paygateSig = self::header($headers, 'X-PayGate-Signature');
        $paygateTs = self::header($headers, 'X-PayGate-Timestamp');
        if ($paygateSig !== null && $paygateTs !== null) {
            $ts = (int) $paygateTs;
            if ($ts <= 0 || abs($now - $ts) > $skewSeconds) {
                return ['ok' => false, 'reason' => 'timestamp skew'];
            }
            $expectedHex = Hmac::hmacSha256Hex($secret, $paygateTs . '.' . $rawBody);
            $presented = preg_replace('/^sha256=/i', '', trim($paygateSig)) ?? '';
            if (!Hmac::safeEqualHex($expectedHex, $presented)) {
                return ['ok' => false, 'reason' => 'invalid signature'];
            }
            $event = self::header($headers, 'X-PayGate-Event');
            $out = ['ok' => true, 'timestamp' => $paygateTs];
            if ($event !== null) {
                $out['eventType'] = $event;
            }

            return $out;
        }

        $pg365 = self::header($headers, 'X-PG365-Signature');
        if ($pg365 !== null) {
            $parts = [];
            foreach (explode(',', $pg365) as $piece) {
                $piece = trim($piece);
                $eq = strpos($piece, '=');
                if ($eq === false) {
                    continue;
                }
                $parts[substr($piece, 0, $eq)] = substr($piece, $eq + 1);
            }
            $t = $parts['t'] ?? null;
            $v1 = $parts['v1'] ?? null;
            if ($t === null || $v1 === null) {
                return ['ok' => false, 'reason' => 'malformed X-PG365-Signature'];
            }
            $ts = (int) $t;
            if ($ts <= 0 || abs($now - $ts) > $skewSeconds) {
                return ['ok' => false, 'reason' => 'timestamp skew'];
            }
            $expected = Hmac::hmacSha256Hex($secret, $t . '.' . $rawBody);
            if (!Hmac::safeEqualHex($expected, $v1)) {
                return ['ok' => false, 'reason' => 'invalid signature'];
            }

            return ['ok' => true, 'timestamp' => $t];
        }

        return ['ok' => false, 'reason' => 'missing webhook signature headers'];
    }

    /**
     * @param array<string, string|list<string>|null> $headers
     */
    private static function header(array $headers, string $name): ?string
    {
        foreach ($headers as $key => $value) {
            if (strcasecmp((string) $key, $name) !== 0) {
                continue;
            }
            if (is_array($value)) {
                $first = $value[0] ?? null;

                return $first === null ? null : (string) $first;
            }

            return $value === null ? null : (string) $value;
        }

        return null;
    }
}
