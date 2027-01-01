<?php

/**
 * @author      Alex Bilbie <hello@alexbilbie.com>
 * @copyright   Copyright (c) Alex Bilbie
 * @license     http://mit-license.org/
 *
 * @link        https://github.com/thephpleague/oauth2-server
 */

declare(strict_types=1);

namespace League\OAuth2\Server\ResponseTypes;

/**
 * Opt-in extension of {@see ResponseTypeInterface} for responses with DPoP-bound tokens. {@see BearerTokenResponse}
 * implements it.
 *
 * The response must have the `token_type` "DPoP". If the client is public, the payload of the refresh token must contain
 * the thumbprint as `dpop_jkt`. The refresh token grant treats a payload without it as not bound to a key.
 *
 * @see https://www.rfc-editor.org/rfc/rfc9449#section-5
 */
interface DPoPResponseTypeInterface
{
    /**
     * Only called if the client has proven that it has the key.
     *
     * @param non-empty-string $keyThumbprint
     */
    public function setDPoPKeyThumbprint(string $keyThumbprint): void;
}
