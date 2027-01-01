<?php

declare(strict_types=1);

namespace LeagueTests\Stubs;

use League\OAuth2\Server\Repositories\AuthCodeClaimRepositoryInterface;

use function in_array;

class ClaimingAuthCodeRepository extends InMemoryAuthCodeRepository implements AuthCodeClaimRepositoryInterface
{
    /**
     * @var list<string>
     */
    public array $claims = [];

    public function claimAuthCode(string $codeId): bool
    {
        $this->claims[] = $codeId;

        if (in_array($codeId, $this->revoked, true)) {
            return false;
        }

        $this->revoked[] = $codeId;

        return true;
    }
}
