<?php

declare(strict_types=1);

namespace LeagueTests\Stubs;

use DateTimeImmutable;
use League\OAuth2\Server\Repositories\PushedAuthorizationRequestRepositoryInterface;

class PushedAuthorizationRequestRepository implements PushedAuthorizationRequestRepositoryInterface
{
    /**
     * @var array<string, string>
     */
    public array $payloads = [];

    /**
     * @var array<string, DateTimeImmutable>
     */
    public array $keepUntil = [];

    /**
     * @var list<string>
     */
    public array $lookups = [];

    public function persistPushedAuthorizationRequest(string $reference, string $payload, DateTimeImmutable $keepUntil): void
    {
        $this->payloads[$reference] = $payload;
        $this->keepUntil[$reference] = $keepUntil;
    }

    public function getPushedAuthorizationRequest(string $reference): ?string
    {
        $this->lookups[] = $reference;

        return $this->payloads[$reference] ?? null;
    }

    public function claimPushedAuthorizationRequest(string $reference): bool
    {
        $exists = isset($this->payloads[$reference]);
        unset($this->payloads[$reference]);

        return $exists;
    }
}
