<?php

declare(strict_types=1);

namespace LeagueTests\Stubs;

use League\OAuth2\Server\Repositories\RefreshTokenClaimRepositoryInterface;

use function in_array;

class ClaimingRefreshTokenRepository extends InMemoryRefreshTokenRepository implements RefreshTokenClaimRepositoryInterface
{
    public int $claims = 0;

    public function claimRefreshToken(string $tokenId): bool
    {
        $this->claims++;

        if (in_array($tokenId, $this->revoked, true)) {
            return false;
        }

        $this->revoked[] = $tokenId;

        return true;
    }
}
