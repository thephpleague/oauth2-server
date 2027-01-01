<?php

declare(strict_types=1);

namespace LeagueTests\Stubs;

use League\OAuth2\Server\Entities\AccessTokenEntityInterface;
use League\OAuth2\Server\Entities\SelfCheckingAccessTokenInterface;
use League\OAuth2\Server\Entities\Traits\EntityTrait;
use League\OAuth2\Server\Entities\Traits\JwtProfileAccessTokenTrait;
use League\OAuth2\Server\Entities\Traits\TokenEntityTrait;

class JwtProfileAccessTokenEntity implements AccessTokenEntityInterface, SelfCheckingAccessTokenInterface
{
    use EntityTrait;
    use JwtProfileAccessTokenTrait;
    use TokenEntityTrait;

    /**
     * @var array<non-empty-string, mixed>
     */
    public array $extraClaims = [];

    /**
     * @return array<non-empty-string, mixed>
     */
    protected function getExtraClaims(): array
    {
        return $this->extraClaims;
    }
}
