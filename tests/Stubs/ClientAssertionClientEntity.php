<?php

declare(strict_types=1);

namespace LeagueTests\Stubs;

use League\OAuth2\Server\Entities\ClientAssertionEntityInterface;

class ClientAssertionClientEntity extends ClientEntity implements ClientAssertionEntityInterface
{
    /**
     * @param non-empty-string             $identifier
     * @param array<array-key, mixed>|null $keys
     */
    public function __construct(string $identifier, private ?array $keys, bool $confidential = true)
    {
        $this->setIdentifier($identifier);
        $this->setRedirectUri('https://client.example/callback');
        $this->isConfidential = $confidential;
    }

    /**
     * {@inheritdoc}
     */
    public function getClientAssertionKeys(): ?array
    {
        return $this->keys;
    }
}
