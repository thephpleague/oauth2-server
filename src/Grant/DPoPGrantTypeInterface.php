<?php

/**
 * @author      Alex Bilbie <hello@alexbilbie.com>
 * @copyright   Copyright (c) Alex Bilbie
 * @license     http://mit-license.org/
 *
 * @link        https://github.com/thephpleague/oauth2-server
 */

declare(strict_types=1);

namespace League\OAuth2\Server\Grant;

/**
 * Opt-in extension of {@see GrantTypeInterface} for grants that can issue DPoP-bound tokens. All grants that extend
 * {@see AbstractGrant} and issue their access tokens with issueAccessToken() do.
 *
 * A grant that uses something up, such as an authorization code, should call assertTokenCanBeIssued() first.
 */
interface DPoPGrantTypeInterface
{
    /**
     * Get a copy of the grant for a single request. Grants are shared between requests, and the key must never end up
     * in another one.
     *
     * @param bool                  $required      Whether the grant may only issue tokens that are bound to a key
     * @param non-empty-string|null $keyThumbprint The key that the client has proven to have
     */
    public function withDPoP(bool $required, ?string $keyThumbprint = null): static;
}
