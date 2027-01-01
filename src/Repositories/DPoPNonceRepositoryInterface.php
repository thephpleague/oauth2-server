<?php

/**
 * @author      Alex Bilbie <hello@alexbilbie.com>
 * @copyright   Copyright (c) Alex Bilbie
 * @license     http://mit-license.org/
 *
 * @link        https://github.com/thephpleague/oauth2-server
 */

declare(strict_types=1);

namespace League\OAuth2\Server\Repositories;

/**
 * Supplies the nonces that clients have to put in their DPoP proofs.
 *
 * Nonces limit the lifetime of proofs that were generated in advance. Clients may use a nonce any number of times, so
 * there is no need to store one per request or client. A server can rotate a random value every few minutes and accept
 * the last two, or derive the nonce from the time with a secret key and store nothing.
 *
 * The nonces of an authorization server and of a resource server are not interchangeable.
 *
 * @see https://www.rfc-editor.org/rfc/rfc9449#section-8
 * @see https://www.rfc-editor.org/rfc/rfc9449#section-9
 */
interface DPoPNonceRepositoryInterface
{
    /**
     * Get the nonce that clients should use from now on. It must be unpredictable, and consist of printable ASCII
     * characters without spaces, double quotes and backslashes.
     *
     * @return non-empty-string
     */
    public function getNonce(): string;

    /**
     * Whether a nonce was supplied by this server recently enough. It comes from the client, and can have any value
     * that consists of the allowed characters.
     *
     * @param non-empty-string $nonce
     */
    public function isNonceValid(string $nonce): bool;
}
