<?php

declare(strict_types=1);

namespace LeagueTests\Stubs;

use League\OAuth2\Server\Entities\RefreshTokenEntityInterface;
use League\OAuth2\Server\Repositories\RefreshTokenRepositoryInterface;

use function in_array;

class InMemoryRefreshTokenRepository implements RefreshTokenRepositoryInterface
{
    /**
     * @var RefreshTokenEntityInterface[]
     */
    public array $persisted = [];

    /**
     * @var string[]
     */
    public array $revoked = [];

    public function getNewRefreshToken(): RefreshTokenEntityInterface
    {
        return new RefreshTokenEntity();
    }

    public function persistNewRefreshToken(RefreshTokenEntityInterface $refreshTokenEntity): void
    {
        $this->persisted[] = $refreshTokenEntity;
    }

    public function revokeRefreshToken(string $tokenId): void
    {
        $this->revoked[] = $tokenId;
    }

    public function isRefreshTokenRevoked(string $tokenId): bool
    {
        return in_array($tokenId, $this->revoked, true);
    }
}
