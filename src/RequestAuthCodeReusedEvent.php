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
 * Emitted when a used or revoked authorization code is presented by the client it was issued to, in a request that is
 * valid otherwise (redirect URI and code verifier included).
 *
 * Listeners should revoke every token that descends from the same authorization. In a race the request that won may not
 * have stored its tokens yet, so also mark the authorization itself as revoked and check that mark when storing tokens.
 *
 * This event only adds identifiers, but like any other RequestEvent it gives access to the request, which contains the
 * code and the client's credentials. Don't log the request as is.
 *
 * @see https://www.rfc-editor.org/rfc/rfc6749#section-4.1.2
 */
class RequestAuthCodeReusedEvent extends RequestEvent
{
    public function __construct(
        string $name,
        ServerRequestInterface $request,
        private string $authCodeId,
        private string $clientId,
        private ?string $userId
    ) {
        parent::__construct($name, $request);
    }

    /**
     * The identifier of the code, as passed to ScopeRepositoryInterface::finalizeScopes() when it was redeemed.
     */
    public function getAuthCodeId(): string
    {
        return $this->authCodeId;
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
