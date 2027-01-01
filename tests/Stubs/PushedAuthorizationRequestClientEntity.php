<?php

declare(strict_types=1);

namespace LeagueTests\Stubs;

use League\OAuth2\Server\Entities\PushedAuthorizationRequestClientInterface;

class PushedAuthorizationRequestClientEntity extends ClientEntity implements PushedAuthorizationRequestClientInterface
{
    public function __construct(private bool $requiresPushedAuthorizationRequests = true)
    {
    }

    public function requiresPushedAuthorizationRequests(): bool
    {
        return $this->requiresPushedAuthorizationRequests;
    }
}
