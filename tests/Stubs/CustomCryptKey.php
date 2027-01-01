<?php

declare(strict_types=1);

namespace LeagueTests\Stubs;

use League\OAuth2\Server\CryptKeyInterface;

/**
 * A key of an application that does not use the CryptKey class, and checks nothing itself.
 */
final class CustomCryptKey implements CryptKeyInterface
{
    public int $reads = 0;

    public function __construct(public string $contents, private ?string $passPhrase = null)
    {
    }

    public function getKeyPath(): string
    {
        return '';
    }

    public function getPassPhrase(): ?string
    {
        return $this->passPhrase;
    }

    public function getKeyContents(): string
    {
        $this->reads++;

        return $this->contents;
    }
}
