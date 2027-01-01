<?php

declare(strict_types=1);

namespace LeagueTests\Stubs;

use Closure;
use League\OAuth2\Server\Entities\AccessTokenEntityInterface;
use League\OAuth2\Server\Entities\RefreshTokenEntityInterface;
use League\OAuth2\Server\Repositories\RefreshTokenPolicyInterface;
use League\OAuth2\Server\Repositories\RefreshTokenRepositoryInterface;

use function in_array;

class RefreshTokenPolicyRepository implements RefreshTokenRepositoryInterface, RefreshTokenPolicyInterface
{
    public int $created = 0;

    /** @var RefreshTokenEntityInterface[] */
    public array $persisted = [];

    /** @var string[] */
    public array $revoked = [];

    /** @var array<array{AccessTokenEntityInterface, string[], string}> */
    public array $policyCalls = [];

    /**
     * @param Closure(string[]): bool $policy
     */
    public function __construct(private Closure $policy, private bool $createsTokens = true)
    {
    }

    /**
     * @param string[] $scopeIdentifiers
     */
    public function shouldIssueRefreshToken(
        AccessTokenEntityInterface $accessToken,
        array $scopeIdentifiers,
        string $grantType
    ): bool {
        $this->policyCalls[] = [$accessToken, $scopeIdentifiers, $grantType];

        return ($this->policy)($scopeIdentifiers);
    }

    public function getNewRefreshToken(): ?RefreshTokenEntityInterface
    {
        $this->created++;

        return $this->createsTokens ? new RefreshTokenEntity() : null;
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
