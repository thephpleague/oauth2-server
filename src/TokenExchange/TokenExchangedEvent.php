<?php

/**
 * @author      Alex Bilbie <hello@alexbilbie.com>
 * @copyright   Copyright (c) Alex Bilbie
 * @license     http://mit-license.org/
 *
 * @link        https://github.com/thephpleague/oauth2-server
 */

declare(strict_types=1);

namespace League\OAuth2\Server\TokenExchange;

use League\OAuth2\Server\Entities\AccessTokenEntityInterface;
use League\OAuth2\Server\RequestAccessTokenEvent;
use SensitiveParameter;

/**
 * Emitted as `RequestEvent::ACCESS_TOKEN_ISSUED` by the token exchange grant.
 *
 * It connects the new token with the tokens it was issued for, for an audit log
 * or to revoke the new token together with the subject token.
 */
class TokenExchangedEvent extends RequestAccessTokenEvent
{
    public function __construct(
        string $name,
        private TokenExchangeRequest $tokenExchangeRequest,
        #[SensitiveParameter]
        AccessTokenEntityInterface $accessToken
    ) {
        parent::__construct($name, $tokenExchangeRequest->getServerRequest(), $accessToken);
    }

    public function getTokenExchangeRequest(): TokenExchangeRequest
    {
        return $this->tokenExchangeRequest;
    }
}
