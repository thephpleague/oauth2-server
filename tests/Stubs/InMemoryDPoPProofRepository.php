<?php

declare(strict_types=1);

namespace LeagueTests\Stubs;

use DateTimeImmutable;
use League\OAuth2\Server\Repositories\DPoPProofRepositoryInterface;

class InMemoryDPoPProofRepository implements DPoPProofRepositoryInterface
{
    /**
     * @var array<string, DateTimeImmutable>
     */
    public array $proofs = [];

    public function claimProof(string $proofId, DateTimeImmutable $expiresAt): bool
    {
        if (isset($this->proofs[$proofId])) {
            return false;
        }

        $this->proofs[$proofId] = $expiresAt;

        return true;
    }
}
