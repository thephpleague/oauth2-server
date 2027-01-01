<?php

declare(strict_types=1);

namespace LeagueTests\Handlers;

use Closure;
use DateTimeImmutable;
use InvalidArgumentException;
use Laminas\Diactoros\ServerRequest;
use Lcobucci\JWT\Builder;
use Lcobucci\JWT\Configuration;
use Lcobucci\JWT\Signer\Key\InMemory;
use Lcobucci\JWT\Signer\Rsa\Sha256;
use League\OAuth2\Server\AuthorizationValidators\BearerTokenValidatorInterface;
use League\OAuth2\Server\CryptKey;
use League\OAuth2\Server\CryptTrait;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\Handlers\AbstractTokenHandler;
use League\OAuth2\Server\Repositories\AccessTokenRepositoryInterface;
use League\OAuth2\Server\Repositories\RefreshTokenRepositoryInterface;
use LeagueTests\Stubs\ClientEntity;
use LogicException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use RuntimeException;

use function array_diff_key;
use function array_keys;
use function base64_encode;
use function json_encode;
use function random_bytes;
use function time;

use const JSON_THROW_ON_ERROR;

class AbstractTokenHandlerTest extends TestCase
{
    use CryptTrait;

    public function setUp(): void
    {
        $this->setEncryptionKey(base64_encode(random_bytes(36)));
    }

    public function testSetBearerTokenValidator(): void
    {
        $request = (new ServerRequest())->withParsedBody([
            'token' => 'abcdef',
        ]);

        $validator = $this->createMock(BearerTokenValidatorInterface::class);
        $validator
            ->expects(self::once())
            ->method('validateBearerToken')
            ->with($request, 'abcdef')
            ->willReturn(['foo' => 'bar']);

        $handler = $this->getAbstractTokenHandler();
        $handler->setBearerTokenValidator($validator);

        $result = (fn () => $this->resolveToken($request))->call($handler);

        self::assertSame(['type' => 'access_token', 'data' => ['foo' => 'bar']], $result);
    }

    public function testResolveAnotherJwtOfThisServer(): void
    {
        // Such as an OpenID Connect ID token that has an identifier
        $idToken = $this->getJwtToken(fn (Builder $builder) =>
            $builder->permittedFor('client1')
                ->relatedTo('user1')
                ->identifiedBy('id1')
                ->expiresAt(new DateTimeImmutable('+1 hour')));
        $request = (new ServerRequest())->withParsedBody(['token' => $idToken]);

        self::assertNull((fn () => $this->resolveToken($request))->call($this->getAbstractTokenHandler()));
    }

    public function testResolveAccessToken(): void
    {
        $accessTokenRepository = $this->createMock(AccessTokenRepositoryInterface::class);
        $accessTokenRepository
            ->expects(self::once())
            ->method('isAccessTokenRevoked')
            ->with('access1')
            ->willReturn(false);

        $handler = $this->getAbstractTokenHandler();
        $handler->setAccessTokenRepository($accessTokenRepository);

        $expireTime = time() + 1000;
        $accessToken = $this->getJwtToken(fn (Builder $builder) =>
            $builder->permittedFor('client1')
                ->relatedTo('user1')
                ->identifiedBy('access1')
                ->expiresAt((new DateTimeImmutable())->setTimestamp($expireTime))
                ->withClaim('foo', 'bar')
                ->withClaim('scopes', []));
        $request = (new ServerRequest())->withParsedBody([
            'token' => $accessToken,
        ]);

        /** @var array{type: non-empty-string, data: array<non-empty-string, mixed>} $result */
        $result = (fn () => $this->resolveToken($request))->call($handler);
        $result['data']['exp'] = $result['data']['exp']->getTimestamp();

        self::assertSame(['type' => 'access_token', 'data' => [
            'aud' => ['client1'],
            'sub' => 'user1',
            'jti' => 'access1',
            'exp' => $expireTime,
            'foo' => 'bar',
            'scopes' => [],
        ]], $result);
    }

    public function testResolveAccessTokenIsRevoked(): void
    {
        $accessTokenRepository = $this->createMock(AccessTokenRepositoryInterface::class);
        $accessTokenRepository
            ->expects(self::once())
            ->method('isAccessTokenRevoked')
            ->with('access1')
            ->willReturn(true);

        $handler = $this->getAbstractTokenHandler();
        $handler->setAccessTokenRepository($accessTokenRepository);

        $expireTime = time() + 1000;
        $accessToken = $this->getJwtToken(fn (Builder $builder) =>
            $builder->permittedFor('client1')
                ->relatedTo('user1')
                ->identifiedBy('access1')
                ->expiresAt((new DateTimeImmutable())->setTimestamp($expireTime))
                ->withClaim('scopes', []));
        $request = (new ServerRequest())->withParsedBody([
            'token' => $accessToken,
        ]);

        $result = (fn () => $this->resolveToken($request))->call($handler);

        self::assertNull($result);
    }

    public function testResolveAccessTokenIsExpired(): void
    {
        $accessTokenRepository = $this->createMock(AccessTokenRepositoryInterface::class);
        $accessTokenRepository->expects(self::never())->method('isAccessTokenRevoked');

        $handler = $this->getAbstractTokenHandler();
        $handler->setAccessTokenRepository($accessTokenRepository);

        $expireTime = time() - 1000;
        $accessToken = $this->getJwtToken(fn (Builder $builder) =>
            $builder->permittedFor('client1')
                ->relatedTo('user1')
                ->identifiedBy('access1')
                ->expiresAt((new DateTimeImmutable())->setTimestamp($expireTime))
                ->withClaim('scopes', []));
        $request = (new ServerRequest())->withParsedBody([
            'token' => $accessToken,
        ]);

        $result = (fn () => $this->resolveToken($request))->call($handler);

        self::assertNull($result);
    }

    public function testResolveAccessTokenWithInvalidToken(): void
    {
        $accessTokenRepository = $this->createMock(AccessTokenRepositoryInterface::class);
        $accessTokenRepository->expects(self::never())->method('isAccessTokenRevoked');

        $handler = $this->getAbstractTokenHandler();
        $handler->setAccessTokenRepository($accessTokenRepository);

        $request = (new ServerRequest())->withParsedBody([
            'token' => 'abcdef',
        ]);

        $result = (fn () => $this->resolveToken($request))->call($handler);

        self::assertNull($result);
    }

    public function testResolveRefreshToken(): void
    {
        // The state of a refresh token is up to the handlers: looking it up may not be free of side effects
        $refreshTokenRepository = $this->createMock(RefreshTokenRepositoryInterface::class);
        $refreshTokenRepository->expects(self::never())->method('isRefreshTokenRevoked');

        $handler = $this->getAbstractTokenHandler();
        $handler->setRefreshTokenRepository($refreshTokenRepository);

        $data = [
            'client_id' => 'client1',
            'refresh_token_id' => 'refresh1',
            'access_token_id' => 'access1',
            'scopes' => [],
            'user_id' => null,
            'expire_time' => time() - 1000,
        ];
        $request = (new ServerRequest())->withParsedBody([
            'token' => $this->encrypt(json_encode($data, flags: JSON_THROW_ON_ERROR)),
        ]);

        $result = (fn () => $this->resolveToken($request))->call($handler);

        self::assertSame(['type' => 'refresh_token', 'data' => $data], $result);
    }

    #[DataProvider('malformedRefreshTokenProvider')]
    public function testResolveMalformedRefreshToken(string $payload): void
    {
        $request = (new ServerRequest())->withParsedBody(['token' => $this->encrypt($payload)]);
        $handler = $this->getAbstractTokenHandler();

        self::assertNull((fn () => $this->resolveToken($request))->call($handler));
    }

    /**
     * @return array<string, array{string}>
     */
    public static function malformedRefreshTokenProvider(): array
    {
        $refreshToken = [
            'client_id' => 'client1',
            'refresh_token_id' => 'refresh1',
            'access_token_id' => 'access1',
            'scopes' => [],
            'user_id' => 'user1',
            'expire_time' => 9999999999,
        ];

        $cases = [
            'not JSON' => ['foo'],
            'not an object' => ['"foo"'],
            'authorization code' => [json_encode([
                'client_id' => 'client1',
                'redirect_uri' => null,
                'auth_code_id' => 'code1',
                'scopes' => [],
                'user_id' => 'user1',
                'expire_time' => 9999999999,
            ], flags: JSON_THROW_ON_ERROR)],
        ];

        foreach (array_keys($refreshToken) as $key) {
            $cases['without ' . $key] = [
                json_encode(array_diff_key($refreshToken, [$key => true]), flags: JSON_THROW_ON_ERROR),
            ];
        }

        return $cases;
    }

    /**
     * Other JWTs, such as an ID token, may be signed with the same key.
     */
    public function testResolveJwtWithoutIdentifier(): void
    {
        $accessTokenRepository = $this->createMock(AccessTokenRepositoryInterface::class);
        $accessTokenRepository->expects(self::never())->method('isAccessTokenRevoked');

        $handler = $this->getAbstractTokenHandler();
        $handler->setAccessTokenRepository($accessTokenRepository);

        $request = (new ServerRequest())->withParsedBody([
            'token' => $this->getJwtToken(static fn (Builder $builder) => $builder->permittedFor('client1')->withClaim('scopes', [])),
        ]);

        self::assertNull((fn () => $this->resolveToken($request))->call($handler));
    }

    /**
     * @param string|string[] $hint
     * @param string[]        $expectedOrder
     */
    #[DataProvider('tokenTypeHintProvider')]
    public function testTokenTypeHintOnlyDecidesTheOrder(string|array|null $hint, array $expectedOrder): void
    {
        $order = [];

        $validator = $this->createMock(BearerTokenValidatorInterface::class);
        $validator->method('validateBearerToken')->willReturnCallback(
            function () use (&$order): never {
                $order[] = 'access_token';

                throw OAuthServerException::accessDenied();
            }
        );

        $handler = $this->getMockBuilder(AbstractTokenHandler::class)
            ->onlyMethods(['respondToRequest', 'decrypt'])
            ->getMock();
        $handler->setBearerTokenValidator($validator);
        $handler->method('decrypt')->willReturnCallback(
            function () use (&$order): never {
                $order[] = 'refresh_token';

                throw new InvalidArgumentException();
            }
        );

        $request = (new ServerRequest())->withParsedBody(['token' => 'abcdef', 'token_type_hint' => $hint]);

        self::assertNull((fn () => $this->resolveToken($request))->call($handler));
        self::assertSame($expectedOrder, $order);
    }

    /**
     * @return array<string, array{string|string[]|null, string[]}>
     */
    public static function tokenTypeHintProvider(): array
    {
        return [
            'none' => [null, ['access_token', 'refresh_token']],
            'access token' => ['access_token', ['access_token', 'refresh_token']],
            'refresh token' => ['refresh_token', ['refresh_token', 'access_token']],
            'unknown' => ['foo', ['access_token', 'refresh_token']],
            'malformed' => [['refresh_token'], ['access_token', 'refresh_token']],
        ];
    }

    public function testRepositoryFailureIsNotAnInvalidToken(): void
    {
        $accessTokenRepository = $this->createMock(AccessTokenRepositoryInterface::class);
        $accessTokenRepository->method('isAccessTokenRevoked')->willThrowException(new RuntimeException('down'));

        $handler = $this->getAbstractTokenHandler();
        $handler->setAccessTokenRepository($accessTokenRepository);

        $request = (new ServerRequest())->withParsedBody([
            'token' => $this->getJwtToken(static fn (Builder $builder) => $builder->identifiedBy('access1')->withClaim('scopes', [])),
        ]);

        $this->expectExceptionObject(new RuntimeException('down'));

        (fn () => $this->resolveToken($request))->call($handler);
    }

    public function testServerErrorIsNotAnInvalidToken(): void
    {
        $exception = OAuthServerException::serverError('down');

        $validator = $this->createMock(BearerTokenValidatorInterface::class);
        $validator->method('validateBearerToken')->willThrowException($exception);

        $handler = $this->getAbstractTokenHandler();
        $handler->setBearerTokenValidator($validator);

        $request = (new ServerRequest())->withParsedBody(['token' => 'abcdef']);

        $this->expectExceptionObject($exception);

        (fn () => $this->resolveToken($request))->call($handler);
    }

    public function testMissingEncryptionKeyIsNotAnInvalidToken(): void
    {
        $handler = $this->getAbstractTokenHandler();
        $handler->setEncryptionKey(null);

        $request = (new ServerRequest())->withParsedBody(['token' => 'abcdef']);

        $this->expectException(LogicException::class);
        $this->expectExceptionMessage('Encryption key not set');

        (fn () => $this->resolveToken($request))->call($handler);
    }

    /**
     * @param array<non-empty-string, mixed> $tokenData
     */
    #[DataProvider('ownershipProvider')]
    public function testIsIssuedTo(array $tokenData, bool $expected): void
    {
        $client = new ClientEntity();
        $client->setIdentifier('client1');

        $handler = $this->getAbstractTokenHandler();

        self::assertSame($expected, (fn () => $this->isIssuedTo($client, $tokenData))->call($handler));
    }

    /**
     * @return array<string, array{array<non-empty-string, mixed>, bool}>
     */
    public static function ownershipProvider(): array
    {
        return [
            'client_id' => [['client_id' => 'client1'], true],
            'other client_id' => [['client_id' => 'client2'], false],
            'client_id wins over audience' => [['client_id' => 'client2', 'aud' => ['client1']], false],
            'audience' => [['aud' => ['client1']], true],
            'audience string' => [['aud' => 'client1'], true],
            'other audience' => [['aud' => ['client2']], false],
            'further audience' => [['aud' => ['client2', 'client1']], false],
            'nothing' => [[], false],
        ];
    }

    public function testResolveRefreshTokenWithInvalidToken(): void
    {
        $refreshTokenRepository = $this->createMock(RefreshTokenRepositoryInterface::class);
        $refreshTokenRepository->expects(self::never())->method('isRefreshTokenRevoked');

        $handler = $this->getAbstractTokenHandler();
        $handler->setRefreshTokenRepository($refreshTokenRepository);

        $request = (new ServerRequest())->withParsedBody([
            'token' => 'abcdef',
        ]);

        $result = (fn () => $this->resolveToken($request))->call($handler);

        self::assertNull($result);
    }

    /**
     * @return AbstractTokenHandler&MockObject
     */
    private function getAbstractTokenHandler(): MockObject
    {
        $handler = $this->getMockBuilder(AbstractTokenHandler::class)->onlyMethods(['respondToRequest'])->getMock();

        $handler->setAccessTokenRepository($this->createMock(AccessTokenRepositoryInterface::class));
        $handler->setEncryptionKey($this->encryptionKey);
        $handler->setPublicKey(new CryptKey('file://' . __DIR__ . '/../Stubs/public.key'));

        return $handler;
    }

    /**
     * @param Closure(Builder): Builder $withBuilder
     *
     * @return non-empty-string
     */
    private function getJwtToken(Closure $withBuilder): string
    {
        $privateKey = new CryptKey('file://' . __DIR__ . '/../Stubs/private.key');

        $contents = $privateKey->getKeyContents();

        if ($contents === '') {
            $contents = 'empty';
        }

        $configuration = Configuration::forAsymmetricSigner(
            new Sha256(),
            InMemory::plainText($contents, $privateKey->getPassPhrase() ?? ''),
            InMemory::plainText('empty', 'empty')
        );

        return $withBuilder($configuration->builder())
            ->getToken($configuration->signer(), $configuration->signingKey())
            ->toString();
    }
}
