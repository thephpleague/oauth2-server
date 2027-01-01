<?php

declare(strict_types=1);

namespace LeagueTests\Stubs;

class OpaqueAccessTokenEntity extends AccessTokenEntity
{
    public function toString(): string
    {
        return 'opaque-' . $this->getIdentifier();
    }
}
