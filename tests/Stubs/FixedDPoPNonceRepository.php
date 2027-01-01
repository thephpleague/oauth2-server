<?php

declare(strict_types=1);

namespace LeagueTests\Stubs;

use League\OAuth2\Server\Repositories\DPoPNonceRepositoryInterface;

use function in_array;

class FixedDPoPNonceRepository implements DPoPNonceRepositoryInterface
{
    /**
     * @var list<string>
     */
    public array $checked = [];

    /**
     * @param non-empty-string $current
     */
    public function __construct(public string $current = 'nonce-2', public string $previous = 'nonce-1')
    {
    }

    public function getNonce(): string
    {
        return $this->current;
    }

    public function isNonceValid(string $nonce): bool
    {
        $this->checked[] = $nonce;

        return in_array($nonce, [$this->current, $this->previous], true);
    }
}
