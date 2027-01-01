<?php

declare(strict_types=1);

namespace LeagueTests\Stubs;

use DateTimeImmutable;
use League\OAuth2\Server\Repositories\ClientAssertionRepositoryInterface;

use function array_key_exists;

class ClientAssertionRepository implements ClientAssertionRepositoryInterface
{
    /**
     * @var array<string, DateTimeImmutable>
     */
    public array $claimed = [];

    public function claimClientAssertion(string $assertionId, DateTimeImmutable $expiresAt): bool
    {
        if (array_key_exists($assertionId, $this->claimed)) {
            return false;
        }

        $this->claimed[$assertionId] = $expiresAt;

        return true;
    }
}
