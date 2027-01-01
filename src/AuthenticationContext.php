<?php

/**
 * @author      Alex Bilbie <hello@alexbilbie.com>
 * @copyright   Copyright (c) Alex Bilbie
 * @license     http://mit-license.org/
 *
 * @link        https://github.com/thephpleague/oauth2-server
 */

declare(strict_types=1);

namespace League\OAuth2\Server;

use DateTimeImmutable;
use DateTimeInterface;
use InvalidArgumentException;

use function floor;
use function is_float;
use function is_int;
use function is_string;
use function preg_match;

/**
 * How and when the user authenticated: the `acr` and `auth_time` values of an
 * access token.
 *
 * An instance without values says that nothing is known about the
 * authentication, so it meets no requirement.
 *
 * @see https://www.rfc-editor.org/rfc/rfc9470#section-6
 */
final class AuthenticationContext
{
    /**
     * The member of authorization codes and refresh tokens that holds the values. Applications may already store an
     * `acr` or `auth_time` of their own there, for example for ID tokens, which nobody has checked.
     */
    private const PAYLOAD_MEMBER = 'authentication_context';

    private readonly ?DateTimeImmutable $authTime;

    /**
     * @param string|null            $acr      The authentication context class reference that was satisfied
     * @param DateTimeInterface|null $authTime When the user last actively authenticated, which is not when a
     *                                         session was resumed or consent was given
     *
     * @throws InvalidArgumentException If the acr contains characters that an `acr_values` parameter cannot hold
     */
    public function __construct(private readonly ?string $acr = null, ?DateTimeInterface $authTime = null)
    {
        if ($acr !== null && !self::isValidAcr($acr)) {
            throw new InvalidArgumentException(
                'An acr must be a non-empty string of printable ASCII characters without spaces, quotes and backslashes'
            );
        }

        // Claims only have whole seconds
        $this->authTime = $authTime === null ? null : self::fromTimestamp($authTime->getTimestamp());
    }

    /**
     * Read the `acr` and `auth_time` members of a token. Members with a wrong
     * type or value count as missing, so that they never meet a requirement.
     *
     * @param array<array-key, mixed> $claims
     *
     * @return self|null Null if there is no usable member
     */
    public static function fromClaims(array $claims): ?self
    {
        $acr = $claims['acr'] ?? null;
        $acr = is_string($acr) && self::isValidAcr($acr) ? $acr : null;

        $authTime = $claims['auth_time'] ?? null;

        // JSON numbers may have a fraction. Beyond 2^53 a float is not exact, and may not fit an integer.
        if (is_float($authTime) && $authTime >= 0 && $authTime < 2 ** 53) {
            $authTime = (int) floor($authTime);
        }

        $authTime = is_int($authTime) && $authTime >= 0 ? self::fromTimestamp($authTime) : null;

        return $acr === null && $authTime === null ? null : new self($acr, $authTime);
    }

    /**
     * @return array{acr?: string, auth_time?: int} Without the values that are not known
     */
    public function toClaims(): array
    {
        $claims = [];

        if ($this->acr !== null) {
            $claims['acr'] = $this->acr;
        }

        if ($this->authTime !== null) {
            $claims['auth_time'] = $this->authTime->getTimestamp();
        }

        return $claims;
    }

    /**
     * Read what {@see toPayload()} has stored in an authorization code or a refresh token.
     *
     * @internal
     *
     * @param array<array-key, mixed> $payload
     */
    public static function fromPayload(array $payload): ?self
    {
        return self::fromClaims((array) ($payload[self::PAYLOAD_MEMBER] ?? []));
    }

    /**
     * The member to add to the payload of an authorization code or a refresh token.
     *
     * @internal
     *
     * @return array{authentication_context?: array{acr?: string, auth_time?: int}}
     */
    public function toPayload(): array
    {
        $claims = $this->toClaims();

        return $claims === [] ? [] : [self::PAYLOAD_MEMBER => $claims];
    }

    public function getAcr(): ?string
    {
        return $this->acr;
    }

    public function getAuthTime(): ?DateTimeImmutable
    {
        return $this->authTime;
    }

    /**
     * The characters of a scope token (RFC 6749, section 3.3). The values are
     * separated by spaces in `acr_values`, and sent in a quoted string in the
     * challenge.
     *
     * @internal
     */
    public static function isValidAcr(string $acr): bool
    {
        return preg_match('/\A[\x21\x23-\x5B\x5D-\x7E]+\z/', $acr) === 1;
    }

    private static function fromTimestamp(int $timestamp): DateTimeImmutable
    {
        return (new DateTimeImmutable('@0'))->setTimestamp($timestamp);
    }
}
