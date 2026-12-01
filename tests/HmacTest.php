<?php

declare(strict_types=1);

namespace GardeshPay\Tests;

use GardeshPay\Hmac;
use GardeshPay\Webhook;
use PHPUnit\Framework\TestCase;

final class HmacTest extends TestCase
{
    public function testMerchantCanonicalMatchesJavaFixtureShape(): void
    {
        $body = '{}';
        $canonical = Hmac::merchantCanonical(
            'POST',
            '/v1/payments',
            '1698052800',
            'n-test-001',
            Hmac::sha256Hex($body)
        );
        $sig = Hmac::hmacSha256Base64('test-only-not-for-production', $canonical);

        self::assertSame(
            $sig,
            Hmac::signMerchantRequest(
                'test-only-not-for-production',
                'POST',
                '/v1/payments',
                '1698052800',
                'n-test-001',
                $body
            )
        );
        self::assertMatchesRegularExpression('#^[A-Za-z0-9+/=]+$#', $sig);
    }

    public function testVerifyWebhookPayGateHeaders(): void
    {
        $secret = 'whsec_test_16chars';
        $raw = '{"type":"payment.succeeded","data":{"paymentId":"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"}}';
        $ts = '1698052800';
        $sig = Hmac::hmacSha256Hex($secret, $ts . '.' . $raw);

        $ok = Webhook::verify(
            $secret,
            $raw,
            [
                'X-PayGate-Signature' => 'sha256=' . $sig,
                'X-PayGate-Timestamp' => $ts,
                'X-PayGate-Event' => 'payment.succeeded',
            ],
            300,
            1698052800
        );

        self::assertTrue($ok['ok']);
        self::assertSame('payment.succeeded', $ok['eventType'] ?? null);
    }

    public function testVerifyWebhookRejectsBadSignature(): void
    {
        $result = Webhook::verify(
            'secret',
            '{}',
            [
                'X-PayGate-Signature' => 'sha256=deadbeef',
                'X-PayGate-Timestamp' => '1698052800',
            ],
            300,
            1698052800
        );

        self::assertFalse($result['ok']);
        self::assertSame('invalid signature', $result['reason']);
    }
}
