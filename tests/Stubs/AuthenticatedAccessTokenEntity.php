<?php

declare(strict_types=1);

namespace LeagueTests\Stubs;

use League\OAuth2\Server\Entities\AuthenticationContextAwareInterface;
use League\OAuth2\Server\Entities\Traits\AuthenticationContextAwareTrait;

class AuthenticatedAccessTokenEntity extends AccessTokenEntity implements AuthenticationContextAwareInterface
{
    use AuthenticationContextAwareTrait;
}
