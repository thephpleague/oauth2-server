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

use League\OAuth2\Server\TokenExchange\Actor;

/**
 * Optional extension for access token entities that can name the party that
 * acts for the subject (RFC 8693, section 4.1). The token exchange grant needs
 * it for delegation.
 *
 * With AccessTokenTrait, the actor is added to the token as the `act` claim. An
 * entity with its own toString() method must add it itself, or resource servers
 * will not know about the delegation.
 */
interface DelegatedTokenInterface
{
    public function getActor(): ?Actor;

    public function setActor(Actor $actor): void;
}
