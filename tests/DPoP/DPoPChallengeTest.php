<?php

declare(strict_types=1);

namespace LeagueTests\DPoP;

use InvalidArgumentException;
use League\OAuth2\Server\DPoP\DPoPChallenge;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

class DPoPChallengeTest extends TestCase
{
    public function testHeaderValue(): void
    {
        self::assertSame('DPoP', (new DPoPChallenge())->toHeaderValue());
        self::assertSame(
            'DPoP algs="ES256 RS256"',
            (new DPoPChallenge())->withAlgorithms(['ES256', 'RS256'])->toHeaderValue()
        );

        $challenge = new DPoPChallenge(
            'my "api" \\',
            ['read', 'write'],
            ['resource_metadata' => 'https://api.example.com/.well-known/oauth-protected-resource']
        );

        self::assertSame(
            'DPoP realm="my \"api\" \\\\", error="invalid_token", error_description="Expired", scope="read write", '
            . 'algs="ES256", resource_metadata="https://api.example.com/.well-known/oauth-protected-resource"',
            $challenge->withAlgorithms(['ES256'])->withError('invalid_token', 'Expired')->toHeaderValue()
        );
    }

    public function testErrorTextCannotInjectParametersOrHeaders(): void
    {
        foreach (["a\r\nSet-Cookie: a=b", 'a", realm="b', 'a\\', "\u{e9}", ''] as $value) {
            self::assertSame('DPoP', (new DPoPChallenge())->withError($value, $value)->toHeaderValue());
        }

        self::assertSame(
            'DPoP error="invalid_token"',
            (new DPoPChallenge())->withError('invalid_token', "a\nb")->toHeaderValue()
        );
    }

    /**
     * @return iterable<string, array{array<string, mixed>}>
     */
    public static function invalidParameterProvider(): iterable
    {
        yield 'empty realm' => [['realm' => '']];
        yield 'line break in the realm' => [['realm' => "a\nb"]];
        yield 'empty scope' => [['scopes' => ['']]];
        yield 'scope with a space' => [['scopes' => ['a b']]];
        yield 'scope with a quote' => [['scopes' => ['a"']]];
        yield 'reserved name' => [['additionalParameters' => ['algs' => 'none']]];
        yield 'invalid name' => [['additionalParameters' => ['a="b", c' => 'd']]];
        yield 'list' => [['additionalParameters' => ['a']]];
        yield 'line break in a value' => [['additionalParameters' => ['a' => "b\r\nc"]]];
    }

    /**
     * @param array{realm?: string, scopes?: list<string>, additionalParameters?: array<string, string>} $arguments
     */
    #[DataProvider('invalidParameterProvider')]
    public function testRejectsInvalidParameters(array $arguments): void
    {
        $this->expectException(InvalidArgumentException::class);
        new DPoPChallenge(...$arguments);
    }
}
