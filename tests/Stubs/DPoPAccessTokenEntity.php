<?php

declare(strict_types=1);

namespace LeagueTests\Stubs;

use League\OAuth2\Server\Entities\DPoPBoundTokenInterface;
use League\OAuth2\Server\Entities\Traits\DPoPBoundTokenTrait;

class DPoPAccessTokenEntity extends AccessTokenEntity implements DPoPBoundTokenInterface
{
    use DPoPBoundTokenTrait;
}
