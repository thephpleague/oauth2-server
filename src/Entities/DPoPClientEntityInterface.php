<?php

/**
 * @author      Alex Bilbie <hello@alexbilbie.com>
 * @copyright   Copyright (c) Alex Bilbie
 * @license     http://mit-license.org/
 *
 * @link        https://github.com/thephpleague/oauth2-server
 */

declare(strict_types=1);

namespace League\OAuth2\Server\Entities;

/**
 * Opt-in extension of {@see ClientEntityInterface} for clients that must use DPoP.
 */
interface DPoPClientEntityInterface
{
    /**
     * The `dpop_bound_access_tokens` client metadata. If true, the client never gets a token without a DPoP proof.
     *
     * Everything that extends AbstractGrant enforces this, and so does BearerTokenResponse for other grants. Only a custom
     * grant that has neither DPoPGrantTypeInterface nor a response type based on BearerTokenResponse must check it itself.
     *
     * @see https://www.rfc-editor.org/rfc/rfc9449#section-5.2
     */
    public function hasDPoPBoundAccessTokens(): bool;
}
