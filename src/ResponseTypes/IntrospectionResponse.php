<?php

/**
 * @author      Hafez Divandari <hafezdivandari@gmail.com>
 * @copyright   Copyright (c) Alex Bilbie
 * @license     http://mit-license.org/
 *
 * @link        https://github.com/thephpleague/oauth2-server
 */

declare(strict_types=1);

namespace League\OAuth2\Server\ResponseTypes;

use DateTimeInterface;
use Psr\Http\Message\ResponseInterface;

use function array_filter;
use function array_merge;
use function array_values;
use function implode;
use function in_array;
use function is_array;
use function json_encode;

use const JSON_THROW_ON_ERROR;

/**
 * Token introspection response (RFC 7662, section 2.2).
 */
class IntrospectionResponse implements IntrospectionResponseTypeInterface
{
    private bool $active = false;

    /**
     * @var non-empty-string|null
     */
    private ?string $tokenType = null;

    /**
     * @var array<non-empty-string, mixed>|null
     */
    private ?array $tokenData = null;

    public function setActive(bool $active): void
    {
        $this->active = $active;
    }

    /**
     * {@inheritdoc}
     */
    public function setTokenType(string $tokenType): void
    {
        $this->tokenType = $tokenType;
    }

    /**
     * {@inheritdoc}
     */
    public function setTokenData(array $tokenData): void
    {
        $this->tokenData = $tokenData;
    }

    public function generateHttpResponse(ResponseInterface $response): ResponseInterface
    {
        $params = [
            'active' => $this->active,
        ];

        if ($this->active === true && $this->tokenType !== null && $this->tokenData !== null) {
            $params = array_merge(
                $params,
                $this->parseParams($this->tokenType, $this->tokenData),
                $this->getExtraParams($this->tokenType, $this->tokenData)
            );
        }

        $params = json_encode($params, flags: JSON_THROW_ON_ERROR);

        $response = $response
            ->withStatus(200)
            ->withHeader('cache-control', 'no-store')
            ->withHeader('content-type', 'application/json; charset=UTF-8');

        $response->getBody()->write($params);

        return $response;
    }

    /**
     * @param non-empty-string               $tokenType
     * @param array<non-empty-string, mixed> $tokenData
     *
     * @return array<non-empty-string, mixed>
     */
    private function parseParams(string $tokenType, array $tokenData): array
    {
        return match ($tokenType) {
            'access_token' => $this->parseAccessTokenParams($tokenData),
            'refresh_token' => $this->parseRefreshTokenParams($tokenData),
            default => [],
        };
    }

    /**
     * @param array<non-empty-string, mixed> $tokenData
     *
     * @return array<non-empty-string, mixed>
     */
    private function parseAccessTokenParams(array $tokenData): array
    {
        $audience = $tokenData['aud'] ?? null;

        if (is_array($audience)) {
            $audience = array_values($audience);
        }

        return $this->filterParams([
            // Custom access tokens may have the scopes as a string already
            'scope' => $tokenData['scope'] ?? implode(' ', (array) ($tokenData['scopes'] ?? [])),
            'client_id' => $tokenData['client_id'] ?? (is_array($audience) ? $audience[0] ?? null : $audience),
            'username' => $tokenData['username'] ?? null,
            'token_type' => 'Bearer',
            'exp' => $this->getTimestamp($tokenData['exp'] ?? null),
            'iat' => $this->getTimestamp($tokenData['iat'] ?? null),
            'nbf' => $this->getTimestamp($tokenData['nbf'] ?? null),
            'sub' => $this->getSubject($tokenData['sub'] ?? null),
            'aud' => $audience,
            'iss' => $tokenData['iss'] ?? null,
            'jti' => $tokenData['jti'] ?? null,
        ]);
    }

    /**
     * @param array<non-empty-string, mixed> $tokenData
     *
     * @return array<non-empty-string, mixed>
     */
    private function parseRefreshTokenParams(array $tokenData): array
    {
        return $this->filterParams([
            'scope' => implode(' ', $tokenData['scopes'] ?? []),
            'client_id' => $tokenData['client_id'] ?? null,
            'exp' => $this->getTimestamp($tokenData['expire_time'] ?? null),
            'sub' => $this->getSubject($tokenData['user_id'] ?? null),
            'jti' => $tokenData['refresh_token_id'] ?? null,
        ]);
    }

    /**
     * Leave out the members that are unknown. They are all optional, and an empty string or list is not a
     * valid value for any of them.
     *
     * @param array<non-empty-string, mixed> $params
     *
     * @return array<non-empty-string, mixed>
     */
    private function filterParams(array $params): array
    {
        return array_filter($params, static fn (mixed $value): bool => !in_array($value, [null, '', []], true));
    }

    /**
     * The subject is a string (RFC 7519, section 4.1.2), but applications may use integer user identifiers.
     */
    private function getSubject(int|string|null $value): ?string
    {
        return $value === null ? null : (string) $value;
    }

    /**
     * Dates are integer timestamps (RFC 7662, section 2.2).
     */
    private function getTimestamp(int|float|string|DateTimeInterface|null $value): ?int
    {
        return match (true) {
            $value === null => null,
            $value instanceof DateTimeInterface => $value->getTimestamp(),
            default => (int) $value,
        };
    }

    /**
     * Add custom members to the response for an active token. They take precedence over the standard ones.
     *
     * @param non-empty-string               $tokenType
     * @param array<non-empty-string, mixed> $tokenData
     *
     * @return array<non-empty-string, mixed>
     */
    protected function getExtraParams(string $tokenType, array $tokenData): array
    {
        return [];
    }
}
