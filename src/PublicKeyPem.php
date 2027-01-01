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

use SensitiveParameter;

use function implode;
use function preg_match_all;
use function str_contains;

/**
 * The public part of a PEM file, which may also have a private key.
 *
 * If OpenSSL looks for a public key and finds an encrypted private key first, it asks for the pass phrase on the
 * terminal, and a console command or a worker hangs. So it must not get to see the private key.
 *
 * @internal
 */
final class PublicKeyPem
{
    /**
     * Blocks that OpenSSL reads a public key from. One with headers, which could be encrypted too, does not match. OpenSSL
     * ignores a byte order mark at the start, and skips a block with text after its last line.
     */
    private const PUBLIC_BLOCK_PATTERN = '/(?:^|\A\xEF\xBB\xBF)-----BEGIN ((?:X509 )?CERTIFICATE|(?:RSA )?PUBLIC KEY)-----'
        . '[A-Za-z0-9+\/=\s]++^-----END \1-----[\x00-\x20]*?$/m';

    /**
     * Return what OpenSSL may read a public key from: the contents as they are if they have no private key, otherwise only
     * the certificates and public keys, in the same order. The result is empty if there is only a private key.
     */
    public static function fromContents(
        #[SensitiveParameter]
        string $contents
    ): string {
        if (!str_contains($contents, 'PRIVATE KEY-----')) {
            return $contents;
        }

        preg_match_all(self::PUBLIC_BLOCK_PATTERN, $contents, $matches);

        return implode("\n", $matches[0]);
    }
}
