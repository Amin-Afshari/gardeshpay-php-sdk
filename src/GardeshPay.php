<?php

declare(strict_types=1);

namespace GardeshPay;

/**
 * Official GardeshPay Merchant API client (server-side only).
 *
 * Create → redirect buyer → {@see self::verifyPayment()} before fulfill.
 */
final class GardeshPay
{
    private readonly string $apiKey;
    private readonly string $hmacSecret;
    private readonly string $baseUrl;
    private readonly int $timeoutMs;

    /**
     * @param array{
     *   apiKey: string,
     *   hmacSecret: string,
     *   baseUrl: string,
     *   timeoutMs?: int
     * } $options
     *   {@code baseUrl} must include {@code /v1}, e.g. {@code https://api.example.com/v1}
     */
    public function __construct(array $options)
    {
        $apiKey = trim((string) ($options['apiKey'] ?? ''));
        $hmacSecret = trim((string) ($options['hmacSecret'] ?? ''));
        $baseUrl = trim((string) ($options['baseUrl'] ?? ''));
        if ($apiKey === '') {
            throw new \InvalidArgumentException('apiKey is required');
        }
        if ($hmacSecret === '') {
            throw new \InvalidArgumentException('hmacSecret is required');
        }
        if ($baseUrl === '') {
            throw new \InvalidArgumentException('baseUrl is required (include /v1)');
        }
        $this->apiKey = $apiKey;
        $this->hmacSecret = $hmacSecret;
        $this->baseUrl = rtrim($baseUrl, '/');
        $this->timeoutMs = (int) ($options['timeoutMs'] ?? 30_000);
    }

    /**
     * Create a payment and return checkout / start-pay URLs.
     *
     * @param array{
     *   orderRef: string,
     *   amountRial: int,
     *   returnUrl: string,
     *   callbackUrl?: string,
     *   description?: string,
     *   expiresInSec?: int,
     *   gatewayId?: string,
     *   customerMobile?: string,
     *   customerFullName?: string,
     *   idempotencyKey?: string,
     *   correlationId?: string
     * } $input
     * @return array<string, mixed>
     */
    public function createPayment(array $input): array
    {
        $body = $this->compact([
            'orderRef' => $input['orderRef'] ?? null,
            'amountRial' => $input['amountRial'] ?? null,
            'returnUrl' => $input['returnUrl'] ?? null,
            'callbackUrl' => $input['callbackUrl'] ?? null,
            'description' => $input['description'] ?? null,
            'expiresInSec' => $input['expiresInSec'] ?? null,
            'gatewayId' => $input['gatewayId'] ?? null,
            'customerMobile' => $input['customerMobile'] ?? null,
            'customerFullName' => $input['customerFullName'] ?? null,
        ]);

        return $this->request(
            'POST',
            '/payments',
            $body,
            $input['idempotencyKey'] ?? Hmac::newIdempotencyKey(),
            isset($input['correlationId']) ? (string) $input['correlationId'] : null
        );
    }

    /** @return array<string, mixed> */
    public function getPayment(string $paymentId): array
    {
        return $this->request('GET', '/payments/' . rawurlencode($paymentId));
    }

    /**
     * Authoritative verify before fulfillment (idempotent).
     * Fulfill only when {@code status === "SUCCEEDED"}.
     *
     * @param array{idempotencyKey?: string}|null $opts
     * @return array<string, mixed>
     */
    public function verifyPayment(string $paymentId, ?array $opts = null): array
    {
        return $this->request(
            'POST',
            '/payments/' . rawurlencode($paymentId) . '/verify',
            null,
            $opts['idempotencyKey'] ?? Hmac::newIdempotencyKey()
        );
    }

    /**
     * @param array{
     *   paymentId: string,
     *   amountRial: int,
     *   reason?: string,
     *   idempotencyKey?: string
     * } $input
     * @return array<string, mixed>
     */
    public function createRefund(array $input): array
    {
        $paymentId = (string) ($input['paymentId'] ?? '');
        $body = $this->compact([
            'amountRial' => $input['amountRial'] ?? null,
            'reason' => $input['reason'] ?? null,
        ]);

        return $this->request(
            'POST',
            '/payments/' . rawurlencode($paymentId) . '/refunds',
            $body,
            $input['idempotencyKey'] ?? Hmac::newIdempotencyKey()
        );
    }

    /**
     * @param array<string, mixed>|null $body
     * @return array<string, mixed>
     */
    private function request(
        string $method,
        string $path,
        ?array $body = null,
        ?string $idempotencyKey = null,
        ?string $correlationId = null
    ): array {
        $pathWithQuery = str_starts_with($path, '/') ? $path : '/' . $path;
        $url = $this->baseUrl . $pathWithQuery;
        $bodyText = ($method === 'GET' || $body === null)
            ? ''
            : (string) json_encode($body, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        $timestamp = Hmac::unixSeconds();
        $nonce = Hmac::newNonce();
        // Sign path always includes /v1 — baseUrl already ends with /v1.
        $signPath = '/v1' . $pathWithQuery;
        $signature = Hmac::signMerchantRequest(
            $this->hmacSecret,
            $method,
            $signPath,
            $timestamp,
            $nonce,
            $bodyText
        );

        $headers = [
            'Accept: application/json',
            'X-Api-Key: ' . $this->apiKey,
            'X-Timestamp: ' . $timestamp,
            'X-Nonce: ' . $nonce,
            'X-Signature: ' . $signature,
        ];
        if ($bodyText !== '') {
            $headers[] = 'Content-Type: application/json';
        }
        if ($idempotencyKey !== null && $idempotencyKey !== '') {
            $headers[] = 'Idempotency-Key: ' . $idempotencyKey;
        }
        if ($correlationId !== null && $correlationId !== '') {
            $headers[] = 'X-Correlation-Id: ' . $correlationId;
        }

        $ch = curl_init($url);
        if ($ch === false) {
            throw new GardeshPayException('curl_init failed', 0);
        }
        $curlOpts = [
            CURLOPT_CUSTOMREQUEST => strtoupper($method),
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_HTTPHEADER => $headers,
            CURLOPT_TIMEOUT_MS => $this->timeoutMs,
        ];
        // POST verify uses an empty body; still send POSTFIELDS so cURL keeps POST.
        if (strtoupper($method) !== 'GET') {
            $curlOpts[CURLOPT_POSTFIELDS] = $bodyText;
        }
        curl_setopt_array($ch, $curlOpts);
        $text = curl_exec($ch);
        if ($text === false) {
            $err = curl_error($ch);
            curl_close($ch);
            throw new GardeshPayException($err !== '' ? $err : 'network error', 0);
        }
        $status = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
        curl_close($ch);

        $json = null;
        if ($text !== '') {
            try {
                $decoded = json_decode($text, true, 512, JSON_THROW_ON_ERROR);
                $json = is_array($decoded) ? $decoded : null;
            } catch (\JsonException) {
                $json = null;
            }
        }

        if ($status < 200 || $status >= 300) {
            $problem = is_array($json) ? $json : null;
            $message = is_array($problem)
                ? (string) ($problem['detail'] ?? $problem['title'] ?? ('HTTP ' . $status))
                : ('HTTP ' . $status);
            throw new GardeshPayException(
                $message,
                $status,
                isset($problem['code']) ? (string) $problem['code'] : null,
                isset($problem['correlationId']) ? (string) $problem['correlationId'] : null,
                $problem,
                $text
            );
        }

        if (is_array($json) && array_key_exists('data', $json) && is_array($json['data'])) {
            return $json['data'];
        }

        return is_array($json) ? $json : [];
    }

    /**
     * Drop nulls so JSON / HMAC match intentional fields only.
     *
     * @param array<string, mixed> $fields
     * @return array<string, mixed>
     */
    private function compact(array $fields): array
    {
        $out = [];
        foreach ($fields as $key => $value) {
            if ($value === null) {
                continue;
            }
            $out[$key] = $value;
        }

        return $out;
    }
}
