<?php

/**
 * @author      Alex Bilbie <hello@alexbilbie.com>
 * @copyright   Copyright (c) Alex Bilbie
 * @license     http://mit-license.org/
 *
 * @link        https://github.com/thephpleague/oauth2-server
 */

declare(strict_types=1);

namespace League\OAuth2\Server\DPoP;

use function base64_decode;
use function base64_encode;
use function rtrim;
use function strtr;

/**
 * Base64url without padding (RFC 7515, section 2).
 *
 * @internal
 */
final class Base64Url
{
    public static function encode(string $data): string
    {
        return rtrim(strtr(base64_encode($data), '+/', '-_'), '=');
    }

    /**
     * Only accepts the one canonical encoding of the data. With a lenient decoder several strings stand for the same
     * key, and each of them would have its own thumbprint.
     */
    public static function decode(string $encoded): ?string
    {
        $data = base64_decode(strtr($encoded, '-_', '+/'), true);

        return $data !== false && self::encode($data) === $encoded ? $data : null;
    }
}
