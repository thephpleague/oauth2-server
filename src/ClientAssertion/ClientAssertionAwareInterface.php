<?php

/**
 * @author      Alex Bilbie <hello@alexbilbie.com>
 * @copyright   Copyright (c) Alex Bilbie
 * @license     http://mit-license.org/
 *
 * @link        https://github.com/thephpleague/oauth2-server
 */

declare(strict_types=1);

namespace League\OAuth2\Server\ClientAssertion;

/**
 * For everything that authenticates clients, such as a grant.
 *
 * An implementation must accept client assertions, must refuse requests with an assertion it cannot verify, and must not
 * let a client with {@see \League\OAuth2\Server\Entities\ClientAssertionEntityInterface::getClientAssertionKeys()}
 * authenticate in any other way. Everything that extends AbstractGrant and calls validateClient() does. A grant that does
 * not call it, but gets the client of a token request from getClientEntityOrFail(), refuses these clients.
 */
interface ClientAssertionAwareInterface
{
    public function setClientAssertionValidator(ClientAssertionValidator $clientAssertionValidator): void;
}
