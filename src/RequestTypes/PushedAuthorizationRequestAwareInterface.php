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
 * Optional addition to AuthorizationRequestInterface, needed to accept pushed authorization requests (RFC 9126).
 *
 * The request URI has to stay with the authorization request until it is completed, also when the application keeps it
 * in a session in between, because that is when the request URI is used up.
 */
interface PushedAuthorizationRequestAwareInterface
{
    /**
     * The request URI the authorization request came from, or null if it was not pushed.
     */
    public function getPushedRequestUri(): ?string;

    public function setPushedRequestUri(?string $requestUri): void;
}
