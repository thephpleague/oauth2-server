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

use Closure;

/**
 * Opt-in extension of {@see GrantTypeInterface} for grants that can issue DPoP-bound tokens. All grants that extend
 * {@see AbstractGrant} and issue their access tokens with issueAccessToken() do.
 *
 * A grant that uses something up, such as an authorization code, has to call assertTokenCanBeIssued() first.
 */
interface DPoPGrantTypeInterface
{
    /**
     * Get a copy of the grant for a single request. Grants are shared between requests, and the key must never end up
     * in another one.
     *
     * @param bool                     $required      Whether the grant may only issue tokens that are bound to a key
     * @param non-empty-string|null    $keyThumbprint The key that the client has proven to have. In
     *                                                completeAuthorizationRequest() it is the one from the `dpop_jkt`
     *                                                parameter, which the authorization code has to be bound to
     * @param (Closure(): void)|null   $claimProof    Uses up the DPoP proof, or throws an OAuthServerException if that
     *                                                has happened before. Null if there is no proof. To be called once
     *                                                the client is authenticated and the request turned out to be valid,
     *                                                but before anything is used up or issued. Further calls have no
     *                                                effect. If the grant never calls it, the server does so before it
     *                                                returns the response: a replay then fails too, but what the grant
     *                                                has used up or stored by then remains
     */
    public function withDPoP(bool $required, ?string $keyThumbprint = null, ?Closure $claimProof = null): static;
}
