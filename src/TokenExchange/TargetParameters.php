<?php

/**
 * @author      Alex Bilbie <hello@alexbilbie.com>
 * @copyright   Copyright (c) Alex Bilbie
 * @license     http://mit-license.org/
 *
 * @link        https://github.com/thephpleague/oauth2-server
 */

declare(strict_types=1);

namespace League\OAuth2\Server\TokenExchange;

use League\OAuth2\Server\Exception\OAuthServerException;
use League\Uri\Contracts\UriException;
use League\Uri\Uri;
use Psr\Http\Message\ServerRequestInterface;
use RuntimeException;

use function count;
use function explode;
use function in_array;
use function is_array;
use function is_string;
use function preg_match;
use function stripos;
use function strlen;
use function urldecode;

/**
 * Reads the `resource` and `audience` parameters, which may be repeated.
 *
 * PHP keeps only the last value of `audience=a&audience=b`. The others are
 * taken from the raw body if it can still be read. If not, the client gets a
 * token for fewer services than it asked for, never for more.
 *
 * @internal
 */
final class TargetParameters
{
    /**
     * The values come from the raw body, where the max_input_vars setting of PHP does not apply
     */
    private const MAX_VALUES = 50;

    /**
     * Splitting a body needs many times its size in memory. This leaves enough room for a subject and an actor token
     */
    private const MAX_BODY_BYTES = 262144;

    /**
     * @throws OAuthServerException
     *
     * @return list<non-empty-string> Absolute URIs without a fragment (RFC 8693, section 2.1)
     */
    public static function getResources(ServerRequestInterface $request): array
    {
        $resources = self::getValues('resource', $request);

        foreach ($resources as $resource) {
            if (!self::isResourceUri($resource)) {
                throw OAuthServerException::invalidTarget('A `resource` must be an absolute URI without a fragment');
            }
        }

        return $resources;
    }

    /**
     * @throws OAuthServerException
     *
     * @return list<non-empty-string>
     */
    public static function getAudiences(ServerRequestInterface $request): array
    {
        $audiences = self::getValues('audience', $request);

        foreach ($audiences as $audience) {
            // They may end up in a token, which has to be valid JSON, or in a log
            if (preg_match('/^[^\p{Cc}]+$/Du', $audience) !== 1) {
                throw OAuthServerException::invalidTarget('An `audience` contains characters that are not allowed');
            }
        }

        return $audiences;
    }

    /**
     * @return list<non-empty-string>
     */
    private static function getValues(string $parameter, ServerRequestInterface $request): array
    {
        $value = ((array) $request->getParsedBody())[$parameter] ?? [];
        $values = is_string($value) ? self::restoreRepeatedValues($parameter, $value, $request) : $value;

        if (!is_array($values)) {
            throw OAuthServerException::invalidRequest($parameter);
        }

        if (count($values) > self::MAX_VALUES) {
            throw OAuthServerException::invalidTarget('Too many target services');
        }

        $unique = [];

        foreach ($values as $item) {
            if (!is_string($item)) {
                throw OAuthServerException::invalidRequest($parameter);
            }

            // Parameters without a value are treated as omitted (RFC 6749, section 3.2)
            if ($item !== '' && !in_array($item, $unique, true)) {
                $unique[] = $item;
            }
        }

        return $unique;
    }

    /**
     * The raw body is only trusted if its last value is the parsed one. Otherwise the parsed parameters were replaced,
     * for example by a middleware, and take precedence.
     *
     * @throws OAuthServerException
     *
     * @return list<string>
     */
    private static function restoreRepeatedValues(
        string $parameter,
        string $parsedValue,
        ServerRequestInterface $request
    ): array {
        $values = [];

        foreach (explode('&', self::getUrlEncodedBody($request)) as $pair) {
            [$name, $value] = explode('=', $pair, 2) + [1 => ''];

            if (urldecode($name) === $parameter) {
                $values[] = urldecode($value);
            }
        }

        return $values !== [] && $values[count($values) - 1] === $parsedValue ? $values : [$parsedValue];
    }

    /**
     * Empty if the body is not available.
     *
     * @throws OAuthServerException If it is too large. The client would not get what it asked for without the body
     */
    private static function getUrlEncodedBody(ServerRequestInterface $request): string
    {
        $body = $request->getBody();

        if (
            stripos($request->getHeaderLine('Content-Type'), 'application/x-www-form-urlencoded') !== 0
            || !$body->isReadable()
            || !$body->isSeekable()
        ) {
            return '';
        }

        try {
            $position = $body->tell();
            $body->rewind();
            $contents = '';

            while (strlen($contents) <= self::MAX_BODY_BYTES && ($chunk = $body->read(8192)) !== '') {
                $contents .= $chunk;
            }

            $body->seek($position);
        } catch (RuntimeException) {
            return '';
        }

        if (strlen($contents) > self::MAX_BODY_BYTES) {
            throw new OAuthServerException('The token request is too large.', 3, 'invalid_request', 413);
        }

        return $contents;
    }

    private static function isResourceUri(string $value): bool
    {
        // League\Uri percent-encodes characters that are not allowed in a URI instead of rejecting them. "#" is not
        // in the list: a URI with an empty fragment has a fragment too (RFC 3986, section 3.5).
        if (preg_match('/^[a-z][a-z0-9+.-]*:(?:[a-z0-9\-._~:\/?\[\]@!$&\'()*+,;=]|%[0-9a-f]{2})+$/iD', $value) !== 1) {
            return false;
        }

        try {
            $userInfo = Uri::new($value)->getUserInfo();
        } catch (UriException) {
            return false;
        }

        // Not a rule of the RFC: credentials would end up in tokens and logs
        return $userInfo === null;
    }
}
