<?php

declare(strict_types=1);

namespace LeagueTests;

use DateTimeImmutable;
use InvalidArgumentException;
use League\OAuth2\Server\AuthenticationContext;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

use const INF;
use const NAN;

class AuthenticationContextTest extends TestCase
{
    public function testToClaims(): void
    {
        $authTime = new DateTimeImmutable('2026-01-02T03:04:05.678+02:00');
        $context = new AuthenticationContext('urn:example:mfa', $authTime);

        self::assertSame(['acr' => 'urn:example:mfa', 'auth_time' => $authTime->getTimestamp()], $context->toClaims());
        self::assertSame('urn:example:mfa', $context->getAcr());
        self::assertSame($authTime->getTimestamp(), $context->getAuthTime()?->getTimestamp());
        self::assertSame([], (new AuthenticationContext())->toClaims());
    }

    #[DataProvider('invalidAcrs')]
    public function testInvalidAcr(string $acr): void
    {
        $this->expectException(InvalidArgumentException::class);

        new AuthenticationContext($acr);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function invalidAcrs(): array
    {
        return [
            'empty' => [''],
            'space' => ['a b'],
            'quote' => ['a"'],
            'backslash' => ['a\\'],
            'line break' => ["a\r\nX-Injected: 1"],
            'trailing line break' => ["a\n"],
            'non-ASCII' => ['é'],
        ];
    }

    /**
     * @param array<string, mixed>                      $claims
     * @param array{acr?: string, auth_time?: int}|null $expected
     */
    #[DataProvider('claims')]
    public function testFromClaims(array $claims, ?array $expected): void
    {
        self::assertSame($expected, AuthenticationContext::fromClaims($claims)?->toClaims());
    }

    /**
     * @return array<string, array{array<string, mixed>, array{acr?: string, auth_time?: int}|null}>
     */
    public static function claims(): array
    {
        return [
            'none' => [['sub' => 'x'], null],
            'both' => [['acr' => 'a', 'auth_time' => 100], ['acr' => 'a', 'auth_time' => 100]],
            'acr that looks like a number' => [['acr' => '0'], ['acr' => '0']],
            'epoch' => [['auth_time' => 0], ['auth_time' => 0]],
            'fraction' => [['auth_time' => 100.9], ['auth_time' => 100]],
            'null' => [['acr' => null, 'auth_time' => null], null],
            'acr list' => [['acr' => ['a']], null],
            'acr integer' => [['acr' => 1], null],
            'acr boolean' => [['acr' => true], null],
            'acr with several values' => [['acr' => 'a b'], null],
            'time as a string' => [['auth_time' => '100'], null],
            'time as a boolean' => [['auth_time' => true], null],
            'time as a list' => [['auth_time' => [100]], null],
            'negative time' => [['auth_time' => -1], null],
            'negative fraction' => [['auth_time' => -0.5], null],
            'huge time' => [['auth_time' => 1e300], null],
            'infinite time' => [['auth_time' => INF], null],
            'not a number' => [['auth_time' => NAN], null],
            'one usable' => [['acr' => 'a', 'auth_time' => 'x'], ['acr' => 'a']],
        ];
    }
}
