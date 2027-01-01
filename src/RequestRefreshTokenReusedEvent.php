<?php

/**
 * @author      Alex Bilbie <hello@alexbilbie.com>
 * @copyright   Copyright (c) Alex Bilbie
 * @license     http://mit-license.org/
 *
 * @link        https://github.com/thephpleague/oauth2-server
 */

declare(strict_types=1);

namespace League\OAuth2\Server;

use Psr\Http\Message\ServerRequestInterface;

/**
 * Emitted when a rotated or otherwise revoked refresh token is presented by the client it was issued to.
 *
 * Listeners should revoke every token that descends from the same authorization. In a race the request that won may not
 * have stored its tokens yet, so also mark the authorization itself as revoked and check that mark when storing tokens.
 *
 * This event only adds identifiers, but like any other RequestEvent it gives access to the request, which contains the
 * refresh token and the client's credentials. Don't log the request as is.
 *
 * @see https://www.rfc-editor.org/rfc/rfc9700#section-4.14.2
 */
class RequestRefreshTokenReusedEvent extends RequestEvent
{
    public function __construct(
        string $name,
        ServerRequestInterface $request,
        private string $refreshTokenId,
        private string $accessTokenId,
        private string $clientId,
        private ?string $userId
    ) {
        parent::__construct($name, $request);
    }

    public function getRefreshTokenId(): string
    {
        return $this->refreshTokenId;
    }

    /**
     * The identifier of the access token that was issued together with the refresh token.
     */
    public function getAccessTokenId(): string
    {
        return $this->accessTokenId;
    }

    public function getClientId(): string
    {
        return $this->clientId;
    }

    public function getUserId(): ?string
    {
        return $this->userId;
    }
}
