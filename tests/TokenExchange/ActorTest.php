<?php

declare(strict_types=1);

namespace LeagueTests\TokenExchange;

use InvalidArgumentException;
use League\OAuth2\Server\TokenExchange\Actor;
use League\OAuth2\Server\TokenExchange\ValidatedToken;
use LeagueTests\Stubs\ClientEntity;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

class ActorTest extends TestCase
{
    public function testChain(): void
    {
        $claim = ['sub' => 'c', 'act' => ['sub' => 'b', 'iss' => 'https://example.com', 'act' => ['email' => 'a@example.com']]];

        $actor = Actor::fromClaim($claim);

        self::assertSame($claim, $actor->toClaim());
        self::assertSame(['sub' => 'c'], $actor->getClaims());
        self::assertSame('b', $actor->getPreviousActor()?->getClaims()['sub']);
        self::assertSame(3, $actor->getDepth());
        self::assertSame(1, $actor->withPreviousActor(null)->getDepth());
    }

    public function testNonIdentityClaimsAreLeftOut(): void
    {
        $actor = new Actor(['sub' => 'a', 'exp' => 1, 'nbf' => 1, 'iat' => 1, 'aud' => 'x', 'jti' => 'y']);

        self::assertSame(['sub' => 'a'], $actor->toClaim());
    }

    public function testClientsAndUsersWithTheSameIdentifierDiffer(): void
    {
        $client = new ClientEntity();
        $client->setIdentifier('5');

        self::assertSame(['sub' => '5', 'client_id' => '5'], Actor::fromClient($client)->toClaim());
        self::assertSame(
            ['sub' => '5', 'client_id' => '5'],
            Actor::fromToken(new ValidatedToken('5', clientIdentifier: '5'))->toClaim()
        );
        self::assertSame(
            ['sub' => '5', 'iss' => 'https://example.com'],
            Actor::fromToken(new ValidatedToken('5', clientIdentifier: '6', issuer: 'https://example.com'))->toClaim()
        );
    }

    /**
     * @return iterable<string, array{mixed}>
     */
    public static function malformedClaimProvider(): iterable
    {
        yield 'null' => [null];
        yield 'string' => ['a'];
        yield 'empty' => [[]];
        yield 'list' => [['a']];
        yield 'only non-identity claims' => [['exp' => 1]];
        yield 'empty name' => [['' => 'a']];
        yield 'empty subject' => [['sub' => '']];
        yield 'subject is not a string' => [['sub' => 1]];
        yield 'issuer is not a string' => [['sub' => 'a', 'iss' => null]];
        yield 'malformed prior actor' => [['sub' => 'a', 'act' => 'b']];
    }

    #[DataProvider('malformedClaimProvider')]
    public function testMalformedClaim(mixed $claim): void
    {
        $this->expectException(InvalidArgumentException::class);

        Actor::fromClaim($claim);
    }

    public function testActClaimIsRefusedInTheConstructor(): void
    {
        $this->expectException(InvalidArgumentException::class);

        new Actor(['sub' => 'a', 'act' => ['sub' => 'b']]);
    }
}
