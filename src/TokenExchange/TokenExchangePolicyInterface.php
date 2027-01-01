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

use League\OAuth2\Server\Exception\OAuthServerException;

/**
 * Decides which token exchanges are allowed. Nothing can be exchanged without
 * the approval of the application.
 */
interface TokenExchangePolicyInterface
{
    /**
     * Called after the client has been authenticated and the tokens have been validated, and before anything is
     * issued.
     *
     * Return null for everything that is not explicitly allowed. At least check that this client may exchange
     * tokens that were issued to the client of the subject token, for this subject and these resources and
     * audiences, and, if there is an actor token, that this client may use it.
     *
     * @throws OAuthServerException To refuse with a specific error, such as `invalid_target` or
     *                              `unauthorized_client`. Returning null is an `invalid_request` error.
     */
    public function authorize(TokenExchangeRequest $request): ?TokenExchangeApproval;
}
