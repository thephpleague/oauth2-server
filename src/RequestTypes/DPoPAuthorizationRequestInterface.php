<?php

/**
 * @author      Alex Bilbie <hello@alexbilbie.com>
 * @copyright   Copyright (c) Alex Bilbie
 * @license     http://mit-license.org/
 *
 * @link        https://github.com/thephpleague/oauth2-server
 */

declare(strict_types=1);

namespace League\OAuth2\Server\RequestTypes;

/**
 * Opt-in extension of {@see AuthorizationRequestInterface} for implementations that can bind the authorization code to
 * a DPoP key.
 *
 * @see https://www.rfc-editor.org/rfc/rfc9449#section-10
 */
interface DPoPAuthorizationRequestInterface
{
    /**
     * @param non-empty-string $keyThumbprint The value of the `dpop_jkt` parameter
     */
    public function setDPoPKeyThumbprint(string $keyThumbprint): void;

    /**
     * @return non-empty-string|null
     */
    public function getDPoPKeyThumbprint(): ?string;
}
