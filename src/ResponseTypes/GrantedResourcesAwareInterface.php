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
 * Opt-in extension of {@see ResponseTypeInterface} for response types that
 * store the RFC 8707 resources of the grant in the refresh token.
 *
 * {@see BearerTokenResponse} implements it. A response type that builds its own
 * refresh token payload must add the list as `resources`, unless it is empty.
 * The refresh token grant treats a payload without `resources` as unrestricted.
 */
interface GrantedResourcesAwareInterface
{
    /**
     * @param list<non-empty-string> $resources All resources of the grant. The access token may be bound
     *                                          to a subset (RFC 8707 section 2.2).
     */
    public function setGrantedResources(array $resources): void;
}
