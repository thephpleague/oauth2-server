<?php

declare(strict_types=1);

namespace LeagueTests\AuthorizationValidators;

use DateInterval;
use DateTimeImmutable;
use Laminas\Diactoros\ServerRequest;
use Lcobucci\JWT\Configuration;
use Lcobucci\JWT\Signer\Key\InMemory;
use Lcobucci\JWT\Signer\Rsa\Sha256;
use League\OAuth2\Server\AuthorizationValidators\BearerTokenValidator;
use League\OAuth2\Server\CryptKey;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\Repositories\AccessTokenRepositoryInterface;
use LeagueTests\Stubs\PemBundle;
use LeagueTests\Stubs\Terminal;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use ReflectionClass;

use function array_diff_key;
use function array_flip;
use function base64_encode;
use function file_get_contents;
use function implode;
use function json_encode;
use function openssl_sign;
use function rtrim;
use function sprintf;
use function str_starts_with;
use function strtr;
use function time;

class BearerTokenValidatorTest extends TestCase
{
    public function testBearerTokenValidatorAcceptsTokenWithoutExpiration(): void
    {
        $accessTokenRepository = $this->createMock(AccessTokenRepositoryInterface::class);
        $accessTokenRepository->expects(self::once())->method('isAccessTokenRevoked')
            ->with('token-id')->willReturn(false);

        $validator = new BearerTokenValidator($accessTokenRepository);
        $validator->setPublicKey(new CryptKey('file://' . __DIR__ . '/../Stubs/public.key'));

        $configuration = Configuration::forAsymmetricSigner(
            new Sha256(),
            InMemory::file(__DIR__ . '/../Stubs/private.key'),
            InMemory::file(__DIR__ . '/../Stubs/public.key')
        );
        $token = $configuration->builder()
            ->permittedFor('client-id')
            ->identifiedBy('token-id')
            ->relatedTo('user-id')
            ->withClaim('scopes', [])
            ->getToken(new Sha256(), InMemory::file(__DIR__ . '/../Stubs/private.key'));

        $validRequest = $validator->validateAuthorization(
            (new ServerRequest())->withHeader('authorization', 'Bearer ' . $token->toString())
        );

        self::assertSame('token-id', $validRequest->getAttribute('oauth_access_token_id'));
        self::assertSame('client-id', $validRequest->getAttribute('oauth_client_id'));
        self::assertSame('user-id', $validRequest->getAttribute('oauth_user_id'));
        self::assertSame([], $validRequest->getAttribute('oauth_scopes'));
    }

    /** @return iterable<string, array{bool}> */
    public static function provideTemporalClaims(): iterable
    {
        yield 'all temporal claims' => [true];
        yield 'expiration only' => [false];
    }

    #[DataProvider('provideTemporalClaims')]
    public function testBearerTokenValidatorAcceptsValidToken(bool $includeOptionalTimes): void
    {
        $accessTokenRepositoryMock = $this->getMockBuilder(AccessTokenRepositoryInterface::class)->getMock();

        $bearerTokenValidator = new BearerTokenValidator($accessTokenRepositoryMock);
        $bearerTokenValidator->setPublicKey(new CryptKey('file://' . __DIR__ . '/../Stubs/public.key'));

        $bearerTokenValidatorReflection = new ReflectionClass(BearerTokenValidator::class);
        $jwtConfiguration = $bearerTokenValidatorReflection->getProperty('jwtConfiguration');

        $builder = $jwtConfiguration->getValue($bearerTokenValidator)->builder()
            ->permittedFor('client-id')
            ->identifiedBy('token-id')
            ->expiresAt((new DateTimeImmutable())->add(new DateInterval('PT1H')))
            ->relatedTo('user-id')
            ->withClaim('scopes', 'scope1 scope2 scope3 scope4');

        if ($includeOptionalTimes) {
            $builder = $builder->issuedAt(new DateTimeImmutable())->canOnlyBeUsedAfter(new DateTimeImmutable());
        }

        $validJwt = $builder->getToken(new Sha256(), InMemory::file(__DIR__ . '/../Stubs/private.key'));

        $request = (new ServerRequest())->withHeader('authorization', sprintf('Bearer %s', $validJwt->toString()));

        $validRequest = $bearerTokenValidator->validateAuthorization($request);

        self::assertArrayHasKey('authorization', $validRequest->getHeaders());
    }

    public function testBearerTokenValidatorRejectsExpiredToken(): void
    {
        $accessTokenRepositoryMock = $this->getMockBuilder(AccessTokenRepositoryInterface::class)->getMock();

        $bearerTokenValidator = new BearerTokenValidator($accessTokenRepositoryMock);
        $bearerTokenValidator->setPublicKey(new CryptKey('file://' . __DIR__ . '/../Stubs/public.key'));

        $bearerTokenValidatorReflection = new ReflectionClass(BearerTokenValidator::class);
        $jwtConfiguration = $bearerTokenValidatorReflection->getProperty('jwtConfiguration');

        $expiredJwt = $jwtConfiguration->getValue($bearerTokenValidator)->builder()
            ->permittedFor('client-id')
            ->identifiedBy('token-id')
            ->issuedAt(new DateTimeImmutable())
            ->canOnlyBeUsedAfter(new DateTimeImmutable())
            ->expiresAt((new DateTimeImmutable())->sub(new DateInterval('PT1H')))
            ->relatedTo('user-id')
            ->withClaim('scopes', 'scope1 scope2 scope3 scope4')
            ->getToken(new Sha256(), InMemory::file(__DIR__ . '/../Stubs/private.key'));

        $request = (new ServerRequest())->withHeader('authorization', sprintf('Bearer %s', $expiredJwt->toString()));

        $this->expectException(OAuthServerException::class);
        $this->expectExceptionCode(9);

        $bearerTokenValidator->validateAuthorization($request);
    }

    public function testBearerTokenValidatorAcceptsExpiredTokenWithinLeeway(): void
    {
        $accessTokenRepositoryMock = $this->getMockBuilder(AccessTokenRepositoryInterface::class)->getMock();

        // We fake generating this token 10 seconds into the future, an extreme example of possible time drift between servers
        $future = (new DateTimeImmutable())->add(new DateInterval('PT10S'));

        $bearerTokenValidator = new BearerTokenValidator($accessTokenRepositoryMock, new DateInterval('PT10S'));
        $bearerTokenValidator->setPublicKey(new CryptKey('file://' . __DIR__ . '/../Stubs/public.key'));

        $bearerTokenValidatorReflection = new ReflectionClass(BearerTokenValidator::class);
        $jwtConfiguration = $bearerTokenValidatorReflection->getProperty('jwtConfiguration');

        $jwtTokenFromFutureWithinLeeway = $jwtConfiguration->getValue($bearerTokenValidator)->builder()
            ->permittedFor('client-id')
            ->identifiedBy('token-id')
            ->issuedAt($future)
            ->canOnlyBeUsedAfter($future)
            ->expiresAt((new DateTimeImmutable())->add(new DateInterval('PT1H')))
            ->relatedTo('user-id')
            ->withClaim('scopes', 'scope1 scope2 scope3 scope4')
            ->getToken(new Sha256(), InMemory::file(__DIR__ . '/../Stubs/private.key'));

        $request = (new ServerRequest())->withHeader('authorization', sprintf('Bearer %s', $jwtTokenFromFutureWithinLeeway->toString()));

        $validRequest = $bearerTokenValidator->validateAuthorization($request);

        self::assertArrayHasKey('authorization', $validRequest->getHeaders());
    }

    public function testBearerTokenValidatorRejectsExpiredTokenBeyondLeeway(): void
    {
        $accessTokenRepositoryMock = $this->getMockBuilder(AccessTokenRepositoryInterface::class)->getMock();

        // We fake generating this token 20 seconds into the future, an extreme example of possible time drift between servers
        $future = (new DateTimeImmutable())->add(new DateInterval('PT20S'));

        $bearerTokenValidator = new BearerTokenValidator($accessTokenRepositoryMock, new DateInterval('PT10S'));
        $bearerTokenValidator->setPublicKey(new CryptKey('file://' . __DIR__ . '/../Stubs/public.key'));

        $bearerTokenValidatorReflection = new ReflectionClass(BearerTokenValidator::class);
        $jwtConfiguration = $bearerTokenValidatorReflection->getProperty('jwtConfiguration');

        $jwtTokenFromFutureBeyondLeeway = $jwtConfiguration->getValue($bearerTokenValidator)->builder()
            ->permittedFor('client-id')
            ->identifiedBy('token-id')
            ->issuedAt($future)
            ->canOnlyBeUsedAfter($future)
            ->expiresAt((new DateTimeImmutable())->add(new DateInterval('PT1H')))
            ->relatedTo('user-id')
            ->withClaim('scopes', 'scope1 scope2 scope3 scope4')
            ->getToken(new Sha256(), InMemory::file(__DIR__ . '/../Stubs/private.key'));

        $request = (new ServerRequest())->withHeader('authorization', sprintf('Bearer %s', $jwtTokenFromFutureBeyondLeeway->toString()));

        $this->expectException(OAuthServerException::class);
        $this->expectExceptionCode(9);

        $bearerTokenValidator->validateAuthorization($request);
    }

    public function testBearerTokenValidatorCaseInsensitiveWithBearerHeader(): void
    {
        $accessTokenRepositoryMock = $this->getMockBuilder(AccessTokenRepositoryInterface::class)->getMock();

        $bearerTokenValidator = new BearerTokenValidator($accessTokenRepositoryMock);
        $bearerTokenValidator->setPublicKey(new CryptKey('file://' . __DIR__ . '/../Stubs/public.key'));

        $bearerTokenValidatorReflection = new ReflectionClass(BearerTokenValidator::class);
        $jwtConfiguration = $bearerTokenValidatorReflection->getProperty('jwtConfiguration');

        $validJwt = $jwtConfiguration->getValue($bearerTokenValidator)->builder()
            ->permittedFor('client-id')
            ->identifiedBy('token-id')
            ->issuedAt(new DateTimeImmutable())
            ->canOnlyBeUsedAfter(new DateTimeImmutable())
            ->expiresAt((new DateTimeImmutable())->add(new DateInterval('PT1H')))
            ->relatedTo('user-id')
            ->withClaim('scopes', 'scope1 scope2 scope3 scope4')
            ->getToken(new Sha256(), InMemory::file(__DIR__ . '/../Stubs/private.key'));

        $request = (new ServerRequest())->withHeader('authorization', sprintf('bEaReR %s', $validJwt->toString()));

        $validRequest = $bearerTokenValidator->validateAuthorization($request);

        self::assertArrayHasKey('authorization', $validRequest->getHeaders());
    }

    /**
     * @return array<string, array{array<string, mixed>}>
     */
    public static function unusableAudienceProvider(): array
    {
        return [
            'missing'          => [[]],
            'null'             => [['aud' => null]],
            'empty list'       => [['aud' => []]],
            'empty string'     => [['aud' => '']],
            'empty list entry' => [['aud' => ['', 'client-id']]],
            'null in a list'   => [['aud' => [null]]],
            'number'           => [['aud' => 1]],
            'nested list'      => [['aud' => [['client-id']]]],
            'object'           => [['aud' => ['id' => 'client-id']]],
        ];
    }

    /**
     * @param array<string, mixed> $audience
     */
    #[DataProvider('unusableAudienceProvider')]
    public function testBearerTokenValidatorRejectsTokenWithoutUsableAudience(array $audience): void
    {
        $accessTokenRepository = $this->createMock(AccessTokenRepositoryInterface::class);
        $accessTokenRepository->expects(self::never())->method('isAccessTokenRevoked');

        $validator = new BearerTokenValidator($accessTokenRepository);
        $validator->setPublicKey(new CryptKey('file://' . __DIR__ . '/../Stubs/public.key'));

        $request = (new ServerRequest())->withHeader('authorization', 'Bearer ' . self::signJwt($audience));

        try {
            $validator->validateAuthorization($request);
            self::fail('The token was accepted');
        } catch (OAuthServerException $e) {
            self::assertSame('access_denied', $e->getErrorType());
            self::assertSame(401, $e->getHttpStatusCode());
        }
    }

    /**
     * @return array<string, array{string|string[]}>
     */
    public static function usableAudienceProvider(): array
    {
        return [
            'string'        => ['client-id'],
            'list'          => [['client-id']],
            'two audiences' => [['client-id', 'https://api.example']],
        ];
    }

    /**
     * @param string|string[] $audience
     */
    #[DataProvider('usableAudienceProvider')]
    public function testBearerTokenValidatorReportsFirstAudienceAsClient(string|array $audience): void
    {
        $validator = new BearerTokenValidator($this->createMock(AccessTokenRepositoryInterface::class));
        $validator->setPublicKey(new CryptKey('file://' . __DIR__ . '/../Stubs/public.key'));

        $request = $validator->validateAuthorization(
            (new ServerRequest())->withHeader('authorization', 'Bearer ' . self::signJwt(['aud' => $audience]))
        );

        self::assertSame('client-id', $request->getAttribute('oauth_client_id'));
    }

    /**
     * Other JWTs that are signed with the same key must not be used as access tokens.
     *
     * @return array<string, array{array<string, mixed>, string[]}>
     */
    public static function otherJwtProvider(): array
    {
        return [
            'without jti'                     => [[], ['jti']],
            'jti is null'                     => [['jti' => null], []],
            'jti is a number'                 => [['jti' => 5], []],
            'jti is a list'                   => [['jti' => ['token-id']], []],
            'OpenID Connect ID token'         => [['iss' => 'https://as.example', 'nonce' => 'n'], ['scopes']],
            'OpenID Connect ID token, no jti' => [['iss' => 'https://as.example', 'nonce' => 'n'], ['scopes', 'jti']],
        ];
    }

    /**
     * @param array<string, mixed> $claims
     * @param string[]             $without
     */
    #[DataProvider('otherJwtProvider')]
    public function testBearerTokenValidatorRejectsOtherJwt(array $claims, array $without): void
    {
        $accessTokenRepository = $this->createMock(AccessTokenRepositoryInterface::class);
        $accessTokenRepository->expects(self::never())->method('isAccessTokenRevoked');

        $validator = new BearerTokenValidator($accessTokenRepository);
        $validator->setPublicKey(new CryptKey('file://' . __DIR__ . '/../Stubs/public.key'));

        $jwt = self::signJwt($claims + ['aud' => 'client-id'], $without);

        try {
            $validator->validateAuthorization((new ServerRequest())->withHeader('authorization', 'Bearer ' . $jwt));
            self::fail('The token was accepted');
        } catch (OAuthServerException $e) {
            self::assertSame('access_denied', $e->getErrorType());
            self::assertSame(401, $e->getHttpStatusCode());
            self::assertSame('The token is not an access token', $e->getHint());
        }
    }

    /**
     * OpenSSL must not see an encrypted private key when it looks for a public key, or it asks for the pass phrase.
     */
    public function testKeyFileWithBothParts(): void
    {
        $arguments = [];
        $expected = [];

        foreach (PemBundle::all() as $name => $bundle) {
            // Only RSA keys are supported
            if (str_starts_with($name, 'RSA')) {
                $arguments[] = [$name, $bundle->contents];
                $expected[] = $name . ': token-id';
            }
        }

        $arguments[] = ['alone', PemBundle::export(PemBundle::newKey(), PemBundle::PASS_PHRASE)];
        $expected[] = 'alone: Public key could not be read';

        $output = Terminal::run(
            <<<'PHP'
                $repository = new class () implements League\OAuth2\Server\Repositories\AccessTokenRepositoryInterface {
                    public function getNewToken(
                        League\OAuth2\Server\Entities\ClientEntityInterface $clientEntity,
                        array $scopes,
                        ?string $userIdentifier = null
                    ): League\OAuth2\Server\Entities\AccessTokenEntityInterface {
                        throw new LogicException();
                    }

                    public function persistNewAccessToken(
                        League\OAuth2\Server\Entities\AccessTokenEntityInterface $accessTokenEntity
                    ): void {
                    }

                    public function revokeAccessToken(string $tokenId): void
                    {
                    }

                    public function isAccessTokenRevoked(string $tokenId): bool
                    {
                        return false;
                    }
                };
                $request = (new Laminas\Diactoros\ServerRequest())->withHeader('authorization', 'Bearer ' . $argv[3]);

                foreach (json_decode($argv[2], true) as [$name, $contents]) {
                    try {
                        $validator = new League\OAuth2\Server\AuthorizationValidators\BearerTokenValidator($repository);
                        $validator->setPublicKey(new LeagueTests\Stubs\CustomCryptKey($contents));
                        $result = $validator->validateAuthorization($request)->getAttribute('oauth_access_token_id');
                    } catch (LogicException $exception) {
                        $result = $exception->getMessage();
                    }

                    echo $name, ': ', $result, "\n";
                }
                PHP,
            json_encode($arguments, JSON_THROW_ON_ERROR),
            self::signJwt(['aud' => 'client-id'])
        );

        if ($output === null) {
            self::markTestSkipped('There is no terminal that OpenSSL could ask on');
        }

        self::assertSame(implode("\n", $expected), $output);
    }

    /**
     * The builder of lcobucci/jwt refuses most of the malformed claims.
     *
     * @param array<string, mixed> $claims
     * @param string[]             $without Claims to leave out
     */
    private static function signJwt(array $claims, array $without = []): string
    {
        $claims += ['jti' => 'token-id', 'sub' => 'user-id', 'scopes' => [], 'exp' => time() + 3600];
        $claims = array_diff_key($claims, array_flip($without));
        $encode = static fn (string $data): string => rtrim(strtr(base64_encode($data), '+/', '-_'), '=');

        $jwt = $encode('{"alg":"RS256","typ":"JWT"}') . '.' . $encode(json_encode($claims, JSON_THROW_ON_ERROR));
        openssl_sign($jwt, $signature, (string) file_get_contents(__DIR__ . '/../Stubs/private.key'), OPENSSL_ALGO_SHA256);

        return $jwt . '.' . $encode($signature);
    }
}
