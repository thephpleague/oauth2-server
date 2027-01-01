<?php

/**
 * @author      Alex Bilbie <hello@alexbilbie.com>
 * @copyright   Copyright (c) Alex Bilbie
 * @license     http://mit-license.org/
 *
 * @link        https://github.com/thephpleague/oauth2-server
 */

declare(strict_types=1);

namespace League\OAuth2\Server\Entities\Traits;

use League\OAuth2\Server\TokenExchange\Actor;

/**
 * Implements {@see \League\OAuth2\Server\Entities\DelegatedTokenInterface}.
 */
trait DelegatedTokenTrait
{
    private ?Actor $actor = null;

    public function getActor(): ?Actor
    {
        return $this->actor;
    }

    public function setActor(Actor $actor): void
    {
        $this->actor = $actor;
    }
}
