<?php

declare(strict_types=1);

namespace LeagueTests\Stubs;

use League\OAuth2\Server\Entities\DPoPClientEntityInterface;

class DPoPClientEntity extends ClientEntity implements DPoPClientEntityInterface
{
    public function hasDPoPBoundAccessTokens(): bool
    {
        return true;
    }
}
