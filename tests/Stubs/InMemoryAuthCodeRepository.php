<?php

declare(strict_types=1);

namespace LeagueTests\Stubs;

use League\OAuth2\Server\Entities\AuthCodeEntityInterface;
use League\OAuth2\Server\Repositories\AuthCodeRepositoryInterface;

use function in_array;

class InMemoryAuthCodeRepository implements AuthCodeRepositoryInterface
{
    /**
     * @var string[]
     */
    public array $revoked = [];

    public function getNewAuthCode(): AuthCodeEntityInterface
    {
        return new AuthCodeEntity();
    }

    public function persistNewAuthCode(AuthCodeEntityInterface $authCodeEntity): void
    {
    }

    public function revokeAuthCode(string $codeId): void
    {
        $this->revoked[] = $codeId;
    }

    public function isAuthCodeRevoked(string $codeId): bool
    {
        return in_array($codeId, $this->revoked, true);
    }
}
