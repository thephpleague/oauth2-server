<?php

declare(strict_types=1);

namespace LeagueTests;

use Closure;
use DateTimeImmutable;
use InvalidArgumentException;
use Laminas\Diactoros\Response;
use Laminas\Diactoros\ServerRequest;
use Lcobucci\JWT\Configuration;
use Lcobucci\JWT\Signer\Key\InMemory;
use Lcobucci\JWT\Signer\Rsa\Sha256;
use League\OAuth2\Server\AuthenticationRequirements;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\Repositories\AccessTokenRepositoryInterface;
use League\OAuth2\Server\ResourceServer;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ServerRequestInterface;

use function array_key_exists;
use function file_get_contents;
use function json_decode;
use function time;

class ResourceServerStepUpTest extends TestCase
{
    /**
     * @param array<non-empty-string, mixed> $claims
     */
    private function validate(array $claims, ?ServerRequestInterface $request = null): ServerRequestInterface
    {
        $key = file_get_contents(__DIR__ . '/Stubs/private.key');
        self::assertNotFalse($key);
        self::assertNotSame('', $key);
        $configuration = Configuration::forAsymmetricSigner(
            new Sha256(),
            InMemory::plainText($key),
            InMemory::plainText('empty')
        );

        $now = new DateTimeImmutable();
        $builder = $configuration->builder()
            ->permittedFor('client')
            ->identifiedBy('token')
            ->relatedTo('user')
            ->issuedAt($now)
            ->canOnlyBeUsedAfter($now)
            ->expiresAt($now->modify('+1 hour'))
            ->withClaim('scopes', []);

        foreach ($claims as $name => $value) {
            $builder = $builder->withClaim($name, $value);
        }

        $token = $builder->getToken($configuration->signer(), $configuration->signingKey())->toString();

        return $this->server()->validateAuthenticatedRequest(
            ($request ?? new ServerRequest())->withHeader('Authorization', 'Bearer ' . $token)
        );
    }

    private function server(): ResourceServer
    {
        return new ResourceServer(
            $this->createMock(AccessTokenRepositoryInterface::class),
            'file://' . __DIR__ . '/Stubs/public.key'
        );
    }

    public function testClaimsBecomeAttributes(): void
    {
        $request = $this->validate(['acr' => 'mfa', 'auth_time' => 1646340198]);

        self::assertSame('mfa', $request->getAttribute('oauth_acr'));
        self::assertSame(1646340198, $request->getAttribute('oauth_auth_time'));
    }

    public function testNoAttributesWithoutUsableClaims(): void
    {
        foreach ([[], ['acr' => ['mfa'], 'auth_time' => '1646340198']] as $claims) {
            // Nor may values from anywhere else be taken for those of the token
            $request = $this->validate(
                $claims,
                (new ServerRequest())->withAttribute('oauth_acr', 'mfa')->withAttribute('oauth_auth_time', time())
            );

            self::assertFalse(array_key_exists('oauth_acr', $request->getAttributes()));
            self::assertFalse(array_key_exists('oauth_auth_time', $request->getAttributes()));
        }
    }

    /**
     * @param Closure(int): array<non-empty-string, mixed> $claims
     * @param string[]                                     $acrValues
     */
    #[DataProvider('requirements')]
    public function testRequireAuthentication(
        Closure $claims,
        array $acrValues,
        ?int $maxAge,
        int $leeway,
        bool $isMet
    ): void {
        $request = $this->validate($claims(time()));

        if (!$isMet) {
            $this->expectException(OAuthServerException::class);
            $this->expectExceptionCode(31);
        }

        $this->server()->requireAuthentication($request, $acrValues, $maxAge, $leeway);

        self::assertTrue($isMet);
    }

    /**
     * @return array<string, array{Closure(int): array<non-empty-string, mixed>, string[], int|null, int, bool}>
     */
    public static function requirements(): array
    {
        return [
            'acr' => [static fn () => ['acr' => 'mfa'], ['hw', 'mfa'], null, 0, true],
            'other acr' => [static fn () => ['acr' => 'pwd'], ['hw', 'mfa'], null, 0, false],
            'no acr' => [static fn () => [], ['mfa'], null, 0, false],
            'acr with a wrong type' => [static fn () => ['acr' => ['mfa']], ['mfa'], null, 0, false],
            'acr with several values' => [static fn () => ['acr' => 'pwd mfa'], ['mfa'], null, 0, false],
            'age' => [static fn (int $now) => ['auth_time' => $now - 50], [], 60, 0, true],
            'too old' => [static fn (int $now) => ['auth_time' => $now - 61], [], 60, 0, false],
            'too old within the leeway' => [static fn (int $now) => ['auth_time' => $now - 65], [], 60, 10, true],
            'too old beyond the leeway' => [static fn (int $now) => ['auth_time' => $now - 71], [], 60, 10, false],
            'no time' => [static fn () => ['acr' => 'mfa'], [], 60, 0, false],
            'time as a string' => [static fn (int $now) => ['auth_time' => (string) $now], [], 60, 0, false],
            'time as a boolean' => [static fn () => ['auth_time' => true], [], 2147483647, 0, false],
            'time in milliseconds' => [static fn (int $now) => ['auth_time' => $now * 1000], [], 60, 0, false],
            'time in the future' => [static fn (int $now) => ['auth_time' => $now + 30], [], 60, 0, false],
            'future within the leeway' => [static fn (int $now) => ['auth_time' => $now + 5], [], 60, 10, true],
            'future beyond the leeway' => [static fn (int $now) => ['auth_time' => $now + 30], [], 60, 10, false],
            'future does not matter for the acr' => [
                static fn (int $now) => ['acr' => 'mfa', 'auth_time' => $now + 30], ['mfa'], null, 0, true,
            ],
            'both' => [static fn (int $now) => ['acr' => 'mfa', 'auth_time' => $now], ['mfa'], 60, 0, true],
            'both, only the acr' => [static fn () => ['acr' => 'mfa'], ['mfa'], 60, 0, false],
            'both, only the age' => [static fn (int $now) => ['auth_time' => $now], ['mfa'], 60, 0, false],
        ];
    }

    public function testRequestThatWasNotValidated(): void
    {
        $this->expectException(OAuthServerException::class);

        $this->server()->requireAuthentication(new ServerRequest(), ['mfa']);
    }

    public function testRequireNothing(): void
    {
        $this->expectException(InvalidArgumentException::class);

        $this->server()->requireAuthentication(new ServerRequest());
    }

    public function testNegativeLeeway(): void
    {
        $this->expectException(InvalidArgumentException::class);

        $this->server()->requireAuthentication(new ServerRequest(), [], 5, -1);
    }

    public function testChallenge(): void
    {
        try {
            $this->server()->requireAuthentication(
                $this->validate(['acr' => 'mfa']),
                ['hw', 'mfa'],
                5,
                errorDescription: 'More recent authentication is required'
            );
            self::fail('The requirement is not met');
        } catch (OAuthServerException $exception) {
            $response = $exception->generateHttpResponse(new Response());
        }

        self::assertSame(401, $response->getStatusCode());
        // Everything that is required, not just what was missing
        self::assertSame(
            ['Bearer error="insufficient_user_authentication", error_description="More recent authentication is required", acr_values="hw mfa", max_age="5"'],
            $response->getHeader('WWW-Authenticate')
        );
        self::assertSame(
            ['error' => 'insufficient_user_authentication', 'error_description' => 'More recent authentication is required'],
            json_decode((string) $response->getBody(), true)
        );
        self::assertSame(5, $exception->getAuthenticationRequirements()?->getMaxAge());
    }

    public function testChallengeWithoutDescription(): void
    {
        $header = OAuthServerException::insufficientUserAuthentication(new AuthenticationRequirements([], 0))
            ->getHttpHeaders()['WWW-Authenticate'];

        self::assertStringStartsWith('Bearer error="insufficient_user_authentication", error_description="', $header);
        self::assertStringEndsWith('", max_age="0"', $header);
        self::assertStringNotContainsString('acr_values', $header);
    }

    #[DataProvider('invalidDescriptions')]
    public function testInvalidDescription(string $description): void
    {
        $this->expectException(InvalidArgumentException::class);

        OAuthServerException::insufficientUserAuthentication(new AuthenticationRequirements(['mfa']), $description);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function invalidDescriptions(): array
    {
        return [
            'empty' => [''],
            'quote' => ['a", max_age="9'],
            'backslash' => ['a\\'],
            'line break' => ["a\r\nX-Injected: 1"],
        ];
    }
}
