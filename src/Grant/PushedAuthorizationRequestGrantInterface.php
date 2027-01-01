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

use League\OAuth2\Server\Entities\ClientEntityInterface;
use League\OAuth2\Server\Exception\OAuthServerException;
use Psr\Http\Message\ServerRequestInterface;

/**
 * Optional interface for grants whose authorization requests can be pushed (RFC 9126).
 *
 * AbstractAuthorizeGrant implements it. A custom grant that does not extend that class has to implement it as well,
 * otherwise its authorization requests are refused at the pushed authorization request endpoint.
 */
interface PushedAuthorizationRequestGrantInterface
{
    /**
     * Authenticate the client as at the token endpoint (RFC 9126 section 2.1). A public client is only identified.
     *
     * @throws OAuthServerException With the error `unauthorized_client` if the client may not use this grant
     */
    public function authenticatePushedAuthorizationRequestClient(ServerRequestInterface $request): ClientEntityInterface;
}
