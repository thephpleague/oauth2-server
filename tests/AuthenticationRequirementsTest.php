<?php

declare(strict_types=1);

namespace LeagueTests;

use DateTimeImmutable;
use InvalidArgumentException;
use League\OAuth2\Server\AuthenticationContext;
use League\OAuth2\Server\AuthenticationRequirements;
use League\OAuth2\Server\RequestTypes\AuthorizationRequest;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

class AuthenticationRequirementsTest extends TestCase
{
    public function testGetters(): void
    {
        $requirements = new AuthenticationRequirements(['b', 'a', 'b'], 0);

        self::assertSame(['b', 'a'], $requirements->getAcrValues());
        self::assertSame(0, $requirements->getMaxAge());
        self::assertSame(['acr_values' => 'b a', 'max_age' => '0'], $requirements->toChallengeParameters());
        self::assertSame(['acr_values' => 'a'], (new AuthenticationRequirements(['a']))->toChallengeParameters());
        self::assertSame(['max_age' => '5'], (new AuthenticationRequirements([], 5))->toChallengeParameters());
    }

    /**
     * @param string[] $acrValues
     */
    #[DataProvider('invalidRequirements')]
    public function testInvalidRequirements(array $acrValues, ?int $maxAge): void
    {
        $this->expectException(InvalidArgumentException::class);

        new AuthenticationRequirements($acrValues, $maxAge);
    }

    /**
     * @return array<string, array{string[], int|null}>
     */
    public static function invalidRequirements(): array
    {
        return [
            'nothing required' => [[], null],
            'negative age' => [[], -1],
            'empty acr' => [[''], 5],
            'several values in one' => [['a b'], null],
            'quote' => [['a", error="x'], null],
            'line break' => [["a\r\nX-Injected: 1"], null],
        ];
    }

    /**
     * @param string[] $acrValues
     */
    #[DataProvider('contexts')]
    public function testIsMetBy(array $acrValues, ?int $maxAge, ?string $acr, ?int $authTime, bool $expected): void
    {
        $requirements = new AuthenticationRequirements($acrValues, $maxAge, new DateTimeImmutable('@1000'));
        $context = new AuthenticationContext($acr, $authTime === null ? null : new DateTimeImmutable('@' . $authTime));

        self::assertSame($expected, $requirements->isMetBy($context));
        self::assertFalse($requirements->isMetBy(null));
    }

    /**
     * @return array<string, array{string[], int|null, string|null, int|null, bool}>
     */
    public static function contexts(): array
    {
        return [
            'first acr' => [['a', 'b'], null, 'a', null, true],
            'second acr' => [['a', 'b'], null, 'b', null, true],
            'other acr' => [['a', 'b'], null, 'c', null, false],
            'no acr' => [['a'], null, null, 1000, false],
            'acr is case-sensitive' => [['a'], null, 'A', null, false],
            'acr is not compared as a number' => [['1'], null, '1.0', null, false],
            'oldest allowed' => [[], 60, null, 940, true],
            'too old' => [[], 60, null, 939, false],
            'no time' => [[], 60, 'a', null, false],
            'zero, logged in before the request' => [[], 0, null, 999, false],
            'zero, logged in after the request' => [[], 0, null, 1030, true],
            'both' => [['a'], 60, 'a', 1000, true],
            'both, only the acr' => [['a'], 60, 'a', 1, false],
            'both, only the age' => [['a'], 60, 'b', 1000, false],
        ];
    }

    public function testSubclassOfAuthorizationRequestMayHavePropertiesOfTheSameName(): void
    {
        $authorizationRequest = new class () extends AuthorizationRequest {
            public string $authenticationRequirements = 'own';

            public string $authenticationContext = 'own';
        };
        $requirements = new AuthenticationRequirements(['mfa']);
        $context = new AuthenticationContext('mfa');
        $authorizationRequest->setAuthenticationRequirements($requirements);
        $authorizationRequest->setAuthenticationContext($context);

        self::assertSame('own', $authorizationRequest->authenticationRequirements);
        self::assertSame('own', $authorizationRequest->authenticationContext);
        self::assertSame($requirements, $authorizationRequest->getAuthenticationRequirements());
        self::assertSame($context, $authorizationRequest->getAuthenticationContext());
    }
}
