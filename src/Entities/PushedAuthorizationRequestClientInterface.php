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
 * Optional addition to ClientEntityInterface for the client metadata parameter
 * "require_pushed_authorization_requests" (RFC 9126 section 6).
 */
interface PushedAuthorizationRequestClientInterface
{
    /**
     * Whether the client may only start an authorization with a pushed authorization request.
     *
     * This is also enforced while the server does not accept pushed authorization requests. The client then cannot use
     * the authorization endpoint at all.
     *
     * The client is taken from the authorization request. A custom grant that does not set it there has to check this
     * itself.
     */
    public function requiresPushedAuthorizationRequests(): bool;
}
