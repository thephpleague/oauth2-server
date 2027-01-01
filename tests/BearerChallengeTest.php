<?php

declare(strict_types=1);

namespace LeagueTests;

use InvalidArgumentException;
use League\OAuth2\Server\BearerChallenge;
use LogicException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

class BearerChallengeTest extends TestCase
{
    private const METADATA_URL = 'https://resource.example.com/.well-known/oauth-protected-resource';

    public function testAllParameters(): void
    {
        $challenge = new BearerChallenge('example', self::METADATA_URL, ['files:read', 'files:write', 'files:read']);

        self::assertSame(
            'Bearer realm="example", error="invalid_token", error_description="The access token expired", '
            . 'scope="files:read files:write", resource_metadata="' . self::METADATA_URL . '"',
            $challenge->toHeaderValue('invalid_token', 'The access token expired')
        );
    }

    public function testUnsetParametersAreOmitted(): void
    {
        self::assertSame('Bearer realm="a"', (new BearerChallenge('a'))->toHeaderValue());
        self::assertSame('Bearer scope="a"', (new BearerChallenge(scopes: ['a']))->toHeaderValue());
        self::assertSame('Bearer error="invalid_token"', (new BearerChallenge())->toHeaderValue('invalid_token'));
    }

    public function testRealmIsEscaped(): void
    {
        self::assertSame(
            'Bearer realm="a \\"quoted\\" \\\\ realm, error=\\"x\\""',
            (new BearerChallenge('a "quoted" \\ realm, error="x"'))->toHeaderValue()
        );
    }

    public function testChallengeWithoutParameters(): void
    {
        $this->expectException(LogicException::class);

        (new BearerChallenge())->toHeaderValue();
    }

    public function testWithDefaults(): void
    {
        $defaults = new BearerChallenge('default', self::METADATA_URL, ['default']);

        self::assertEquals($defaults, (new BearerChallenge())->withDefaults($defaults));
        self::assertEquals(
            new BearerChallenge('own', self::METADATA_URL, ['own']),
            (new BearerChallenge('own', null, ['own']))->withDefaults($defaults)
        );
    }

    #[DataProvider('invalidRealms')]
    public function testInvalidRealm(string $realm): void
    {
        $this->expectException(InvalidArgumentException::class);

        new BearerChallenge($realm);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function invalidRealms(): array
    {
        return [
            'empty' => [''],
            'CRLF' => ["a\r\nSet-Cookie: b=c"],
            'trailing line feed' => ["a\n"],
            'NUL' => ["a\0"],
            'DEL' => ["a\x7F"],
            'non-ASCII' => ['é'],
        ];
    }

    #[DataProvider('invalidMetadataUrls')]
    public function testInvalidMetadataUrl(string $url): void
    {
        $this->expectException(InvalidArgumentException::class);

        new BearerChallenge(resourceMetadataUrl: $url);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function invalidMetadataUrls(): array
    {
        return [
            'empty' => [''],
            'http' => ['http://resource.example.com/'],
            'fragment' => [self::METADATA_URL . '#a'],
            'quote' => [self::METADATA_URL . '", error="x'],
            'CRLF' => [self::METADATA_URL . "\r\nX-Injected: 1"],
        ];
    }

    #[DataProvider('invalidScopes')]
    public function testInvalidScope(string $scope): void
    {
        $this->expectException(InvalidArgumentException::class);

        new BearerChallenge(scopes: [$scope]);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function invalidScopes(): array
    {
        return [
            'empty' => [''],
            'space' => ['a b'],
            'quote' => ['a"'],
            'backslash' => ['a\\'],
            'line feed' => ["a\n"],
            'non-ASCII' => ['é'],
        ];
    }

    #[DataProvider('invalidErrorTexts')]
    public function testInvalidErrorText(string $text): void
    {
        self::assertFalse(BearerChallenge::isValidErrorText($text));

        $challenge = new BearerChallenge('realm');

        foreach ([[$text, null], ['invalid_token', $text]] as [$error, $description]) {
            try {
                $challenge->toHeaderValue($error, $description);
                self::fail('The text should have been rejected');
            } catch (InvalidArgumentException $exception) {
                self::assertStringNotContainsString("\n", $exception->getMessage());
            }
        }
    }

    /**
     * @return array<string, array{string}>
     */
    public static function invalidErrorTexts(): array
    {
        return [
            'empty' => [''],
            'quote' => ['a "b"'],
            'backslash' => ['a\\b'],
            'CRLF' => ["a\r\nX-Injected: 1"],
            'trailing line feed' => ["a\n"],
            'tab' => ["a\tb"],
            'non-ASCII' => ['é'],
        ];
    }
}
