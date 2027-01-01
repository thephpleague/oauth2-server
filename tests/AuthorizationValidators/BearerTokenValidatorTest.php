<?php

declare(strict_types=1);

namespace LeagueTests\AuthorizationValidators;

use DateInterval;
use DateTimeImmutable;
use InvalidArgumentException;
use Laminas\Diactoros\ServerRequest;
use Lcobucci\JWT\Configuration;
use Lcobucci\JWT\Signer\Key\InMemory;
use Lcobucci\JWT\Signer\Rsa\Sha256;
use League\OAuth2\Server\AuthorizationValidators\BearerTokenValidator;
use League\OAuth2\Server\CryptKey;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\Repositories\AccessTokenRepositoryInterface;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;
use ReflectionClass;

use function sprintf;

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
     * @return iterable<string, array{mixed, string[]|null, bool}>
     */
    public static function provideResourceClaims(): iterable
    {
        $api = 'https://api.example.com/';
        $other = 'https://other.example.com/';

        yield 'not configured, no resource' => [null, null, true];
        yield 'not configured, any resource' => [[$other], null, true];
        yield 'bound' => [[$api], [$api], true];
        yield 'bound, claim is a string' => [$api, [$api], true];
        yield 'bound to several' => [[$other, $api], [$api], true];
        yield 'bound to an alias' => [[$api], ['urn:example:api', $api], true];
        yield 'no resource' => [null, [$api], false];
        yield 'empty resource' => [[], [$api], false];
        yield 'other resource' => [[$other], [$api], false];
        yield 'no prefix match' => [[$api . 'v1'], [$api], false];
        yield 'no normalization' => [['https://API.example.com'], [$api], false];
        yield 'no type juggling' => [[true, 0], [$api], false];
    }

    /**
     * @param string[]|null $resourceIdentifiers
     */
    #[DataProvider('provideResourceClaims')]
    public function testResourceIdentifiers(mixed $claim, ?array $resourceIdentifiers, bool $accepted): void
    {
        $validator = new BearerTokenValidator($this->createMock(AccessTokenRepositoryInterface::class));
        $validator->setPublicKey(new CryptKey('file://' . __DIR__ . '/../Stubs/public.key'));

        if ($resourceIdentifiers !== null) {
            $validator->setResourceIdentifiers($resourceIdentifiers);
        }

        $key = InMemory::file(__DIR__ . '/../Stubs/private.key');
        $builder = Configuration::forAsymmetricSigner(new Sha256(), $key, $key)->builder()
            ->permittedFor('client-id')
            ->identifiedBy('token-id')
            ->relatedTo('user-id')
            ->withClaim('scopes', []);

        if ($claim !== null) {
            $builder = $builder->withClaim('resource', $claim);
        }

        $request = (new ServerRequest())
            ->withAttribute('oauth_resource_indicators', ['https://stale.example.com/'])
            ->withHeader('authorization', 'Bearer ' . $builder->getToken(new Sha256(), $key)->toString());

        if (!$accepted) {
            $this->expectException(OAuthServerException::class);
            $this->expectExceptionCode(9);
        }

        $attribute = $validator->validateAuthorization($request)->getAttribute('oauth_resource_indicators');

        // Without the claim, the value that was there before is gone
        self::assertSame($claim === null ? null : (array) $claim, $attribute);
    }

    /**
     * @param string[] $resourceIdentifiers
     */
    #[TestWith([[]])]
    #[TestWith([['https://api.example.com/', '']])]
    public function testResourceIdentifiersCannotBeEmpty(array $resourceIdentifiers): void
    {
        $validator = new BearerTokenValidator($this->createMock(AccessTokenRepositoryInterface::class));

        $this->expectException(InvalidArgumentException::class);

        $validator->setResourceIdentifiers($resourceIdentifiers);
    }
}
