<?php

declare(strict_types=1);

namespace LeagueTests\Stubs;

use League\OAuth2\Server\Entities\DelegatedTokenInterface;
use League\OAuth2\Server\Entities\ResourceRestrictedTokenInterface;
use League\OAuth2\Server\Entities\Traits\DelegatedTokenTrait;
use League\OAuth2\Server\Entities\Traits\ResourceRestrictedTokenTrait;

class ExchangedAccessTokenEntity extends AccessTokenEntity implements DelegatedTokenInterface, ResourceRestrictedTokenInterface
{
    use DelegatedTokenTrait;
    use ResourceRestrictedTokenTrait;
}
