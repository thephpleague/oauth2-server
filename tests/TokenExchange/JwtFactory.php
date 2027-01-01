<?php

declare(strict_types=1);

namespace LeagueTests\TokenExchange;

use function base64_encode;
use function file_get_contents;
use function json_encode;
use function openssl_sign;
use function rtrim;
use function strtr;
use function time;

use const JSON_THROW_ON_ERROR;
use const OPENSSL_ALGO_SHA256;

/**
 * Creates JWTs signed with the key of the tests, whatever their claims are.
 */
final class JwtFactory
{
    /**
     * An access token as issued with AccessTokenTrait. A claim that is set to null is left out.
     *
     * @param array<string, mixed> $claims
     * @param array<string, mixed> $headers
     *
     * @return non-empty-string
     */
    public static function create(array $claims = [], array $headers = []): string
    {
        $claims += [
            'aud' => 'frontend',
            'jti' => 'subject-jti',
            'iat' => time() - 10,
            'nbf' => time() - 10,
            'exp' => time() + 600,
            'sub' => 'user1',
            'scopes' => ['read', 'write'],
        ];

        foreach ($claims as $name => $value) {
            if ($value === null) {
                unset($claims[$name]);
            }
        }

        return self::sign(
            json_encode($headers + ['typ' => 'JWT', 'alg' => 'RS256'], JSON_THROW_ON_ERROR),
            json_encode($claims, JSON_THROW_ON_ERROR)
        );
    }

    /**
     * @return non-empty-string
     */
    public static function sign(string $headers, string $claims): string
    {
        $payload = self::encode($headers) . '.' . self::encode($claims);
        openssl_sign($payload, $signature, (string) file_get_contents(__DIR__ . '/../Stubs/private.key'), OPENSSL_ALGO_SHA256);

        return $payload . '.' . self::encode($signature);
    }

    public static function encode(string $value): string
    {
        return rtrim(strtr(base64_encode($value), '+/', '-_'), '=');
    }
}
