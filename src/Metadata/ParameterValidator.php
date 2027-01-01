<?php

/**
 * @author      Alex Bilbie <hello@alexbilbie.com>
 * @copyright   Copyright (c) Alex Bilbie
 * @license     http://mit-license.org/
 *
 * @link        https://github.com/thephpleague/oauth2-server
 */

declare(strict_types=1);

namespace League\OAuth2\Server\Metadata;

use InvalidArgumentException;
use League\Uri\Exceptions\SyntaxError;
use League\Uri\Uri;

use function array_unique;
use function array_values;
use function in_array;
use function is_string;
use function preg_match;
use function sprintf;
use function str_contains;

/**
 * Validates the values published in resource server metadata and challenges.
 *
 * Messages name the offending parameter but never repeat its value.
 *
 * @internal
 */
final class ParameterValidator
{
    /**
     * An absolute https URL without a fragment.
     *
     * @throws InvalidArgumentException
     */
    public static function httpsUrl(string $name, string $url): string
    {
        self::url($name, $url, ['https']);

        if (str_contains($url, '#')) {
            throw new InvalidArgumentException(sprintf('`%s` must not contain a fragment', $name));
        }

        return $url;
    }

    /**
     * An absolute http or https URL of a human-readable page.
     *
     * @throws InvalidArgumentException
     */
    public static function pageUrl(string $name, string $url): string
    {
        return self::url($name, $url, ['https', 'http']);
    }

    /**
     * Scope tokens as defined in RFC 6749, section 3.3.
     *
     * @param array<array-key, mixed> $scopes
     *
     * @return list<string>
     *
     * @throws InvalidArgumentException
     */
    public static function scopes(string $name, array $scopes): array
    {
        $scopes = self::stringList($name, $scopes);

        foreach ($scopes as $scope) {
            if (preg_match('/\A[\x21\x23-\x5B\x5D-\x7E]+\z/', $scope) !== 1) {
                throw new InvalidArgumentException(
                    sprintf('`%s` must only contain scope tokens as defined in RFC 6749, section 3.3', $name)
                );
            }
        }

        return $scopes;
    }

    /**
     * Non-empty strings, without duplicates.
     *
     * @param array<array-key, mixed> $values
     *
     * @return list<string>
     *
     * @throws InvalidArgumentException
     */
    public static function stringList(string $name, array $values): array
    {
        $strings = [];

        foreach ($values as $value) {
            if (!is_string($value)) {
                throw new InvalidArgumentException(sprintf('`%s` must be a list of strings', $name));
            }

            $strings[] = self::text($name, $value);
        }

        return array_values(array_unique($strings));
    }

    /**
     * A non-empty UTF-8 string without control characters.
     *
     * @throws InvalidArgumentException
     */
    public static function text(string $name, string $value): string
    {
        if (preg_match('/\A[^\x00-\x1F\x7F]+\z/u', $value) !== 1) {
            throw new InvalidArgumentException(
                sprintf('`%s` must be non-empty valid UTF-8 without control characters', $name)
            );
        }

        return $value;
    }

    /**
     * The URL is returned untouched because clients compare it code point by
     * code point (RFC 9728, section 6).
     *
     * @param list<string> $schemes
     *
     * @throws InvalidArgumentException
     */
    private static function url(string $name, string $url, array $schemes): string
    {
        // RFC 3986, section 2: nothing else may appear in a URI, which also
        // rules out whitespace, control characters, quotes and backslashes
        if (preg_match('/\A(?:[A-Za-z0-9\-._~:\/?#\[\]@!$&\'()*+,;=]|%[0-9A-Fa-f]{2})+\z/', $url) !== 1) {
            throw new InvalidArgumentException(sprintf('`%s` must be a valid URL', $name));
        }

        try {
            $uri = Uri::new($url);
        } catch (SyntaxError $exception) {
            throw new InvalidArgumentException(sprintf('`%s` must be a valid URL', $name), 0, $exception);
        }

        if (!in_array($uri->getScheme(), $schemes, true) || in_array($uri->getHost(), [null, ''], true)) {
            throw new InvalidArgumentException(
                sprintf('`%s` must be an absolute URL using the %s scheme', $name, $schemes[0])
            );
        }

        // RFC 9110, section 4.2.4: userinfo must not be sent in http(s) URLs
        if ($uri->getUserInfo() !== null) {
            throw new InvalidArgumentException(sprintf('`%s` must not contain user information', $name));
        }

        return $url;
    }
}
