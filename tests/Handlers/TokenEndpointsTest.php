<?php

declare(strict_types=1);

namespace LeagueTests\Handlers;

use DateInterval;
use DateTimeImmutable;
use Laminas\Diactoros\Response;
use Laminas\Diactoros\ServerRequest;
use Lcobucci\JWT\Encoding\ChainedFormatter;
use Lcobucci\JWT\Encoding\JoseEncoder;
use Lcobucci\JWT\Signer\Key\InMemory;
use Lcobucci\JWT\Signer\Rsa\Sha256;
use Lcobucci\JWT\Token\Builder;
use League\OAuth2\Server\AuthorizationValidators\BearerTokenValidator;
use League\OAuth2\Server\AuthorizationValidators\BearerTokenValidatorInterface;
use League\OAuth2\Server\CryptKey;
use League\OAuth2\Server\Entities\AccessTokenEntityInterface;
use League\OAuth2\Server\Entities\ClientEntityInterface;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\Handlers\TokenIntrospectionHandler;
use League\OAuth2\Server\Handlers\TokenRevocationHandler;
use League\OAuth2\Server\Repositories\AccessTokenRepositoryInterface;
use League\OAuth2\Server\Repositories\ClientRepositoryInterface;
use League\OAuth2\Server\Repositories\RefreshTokenRepositoryInterface;
use League\OAuth2\Server\RequestEvent;
use League\OAuth2\Server\ResponseTypes\BearerTokenResponse;
use League\OAuth2\Server\TokenServer;
use LeagueTests\Stubs\AccessTokenEntity;
use LeagueTests\Stubs\ClientEntity;
use LeagueTests\Stubs\OpaqueAccessTokenEntity;
use LeagueTests\Stubs\OpaqueTokenValidator;
use LeagueTests\Stubs\RefreshTokenEntity;
use LogicException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ServerRequestInterface;
use RuntimeException;

use function json_decode;

/**
 * Exercises both endpoints with the tokens that the authorization server issues.
 */
class TokenEndpointsTest extends TestCase
{
    private const ENCRYPTION_KEY = 'a sufficiently long encryption key';

    private AccessTokenRepositoryInterface&MockObject $accessTokenRepository;

    private RefreshTokenRepositoryInterface&MockObject $refreshTokenRepository;

    private TokenServer $server;

    /** @var string[] */
    private array $events = [];

    public function setUp(): void
    {
        $clients = [
            'client1' => $this->createClient('client1'),
            'client2' => $this->createClient('client2'),
            'api1' => $this->createClient('api1'),
            'public1' => $this->createClient('public1', false),
            'public2' => $this->createClient('public2', false),
        ];

        $clientRepository = $this->createMock(ClientRepositoryInterface::class);
        $clientRepository->method('getClientEntity')
            ->willReturnCallback(static fn (string $id): ?ClientEntityInterface => $clients[$id] ?? null);
        $clientRepository->method('validateClient')
            ->willReturnCallback(static fn (string $id, ?string $secret): bool => $secret === 'secret');

        $this->accessTokenRepository = $this->createMock(AccessTokenRepositoryInterface::class);
        $this->refreshTokenRepository = $this->createMock(RefreshTokenRepositoryInterface::class);

        $this->server = new TokenServer(
            $clientRepository,
            $this->accessTokenRepository,
            $this->refreshTokenRepository,
            'file://' . __DIR__ . '/../Stubs/public.key',
            self::ENCRYPTION_KEY
        );

        foreach ([RequestEvent::CLIENT_AUTHENTICATION_FAILED, RequestEvent::REFRESH_TOKEN_CLIENT_FAILED] as $name) {
            $this->server->getEmitter()->subscribeTo($name, function () use ($name): void {
                $this->events[] = $name;
            });
        }
    }

    public function testIntrospectOwnAccessToken(): void
    {
        [$accessToken] = $this->issueTokens('client1');

        $body = $this->introspect('client1', $accessToken);

        self::assertTrue($body['active']);
        self::assertSame('client1', $body['client_id']);
        self::assertSame('access1', $body['jti']);
        self::assertSame('user1', $body['sub']);
        self::assertSame('Bearer', $body['token_type']);
        self::assertIsInt($body['exp']);
        self::assertIsInt($body['iat']);
        self::assertIsInt($body['nbf']);
    }

    public function testIntrospectOwnRefreshToken(): void
    {
        [, $refreshToken] = $this->issueTokens('client1');

        $this->refreshTokenRepository->expects(self::once())
            ->method('isRefreshTokenRevoked')
            ->with('refresh1')
            ->willReturn(false);

        $body = $this->introspect('client1', $refreshToken);

        self::assertTrue($body['active']);
        self::assertSame('client1', $body['client_id']);
        self::assertSame('refresh1', $body['jti']);
        self::assertSame('user1', $body['sub']);
        self::assertIsInt($body['exp']);
        self::assertArrayNotHasKey('token_type', $body);
    }

    public function testIntrospectRequiresConfidentialClient(): void
    {
        [$accessToken] = $this->issueTokens('public1');

        $this->accessTokenRepository->expects(self::never())->method('isAccessTokenRevoked');

        try {
            // Not even for its own token, and whatever secret it makes up
            $this->introspect('public1', $accessToken);
            self::fail('The expected exception was not thrown');
        } catch (OAuthServerException $exception) {
            self::assertSame('invalid_client', $exception->getErrorType());
            self::assertSame(401, $exception->getHttpStatusCode());
            self::assertSame([RequestEvent::CLIENT_AUTHENTICATION_FAILED], $this->events);
        }
    }

    public function testIntrospectForeignTokensByDefault(): void
    {
        [$accessToken, $refreshToken] = $this->issueTokens('client1');

        $this->refreshTokenRepository->expects(self::never())->method('isRefreshTokenRevoked');

        self::assertSame(['active' => false], $this->introspect('client2', $accessToken));
        self::assertSame([], $this->events);
        self::assertSame(['active' => false], $this->introspect('client2', $refreshToken));
        self::assertSame([RequestEvent::REFRESH_TOKEN_CLIENT_FAILED], $this->events);
    }

    public function testIntrospectAccessTokenAsAudience(): void
    {
        $validator = $this->createMock(BearerTokenValidatorInterface::class);
        $validator->method('validateBearerToken')
            ->willReturn(['jti' => 'access1', 'client_id' => 'client1', 'aud' => ['api0', 'api1']]);

        $handler = new TokenIntrospectionHandler();
        $handler->setBearerTokenValidator($validator);
        $this->server->setTokenIntrospectionHandler($handler);

        self::assertTrue($this->introspect('api1', 'token1')['active']);
        self::assertSame(['active' => false], $this->introspect('client2', 'token1'));
    }

    public function testIntrospectWithCustomAuthorization(): void
    {
        $this->server->setTokenIntrospectionHandler(new class () extends TokenIntrospectionHandler {
            /**
             * {@inheritdoc}
             */
            protected function mayIntrospect(ClientEntityInterface $client, string $tokenType, array $tokenData): bool
            {
                return parent::mayIntrospect($client, $tokenType, $tokenData)
                    || ($tokenType === 'access_token' && $client->getIdentifier() === 'api1');
            }
        });

        [$accessToken, $refreshToken] = $this->issueTokens('client1');

        self::assertTrue($this->introspect('client1', $accessToken)['active']);
        self::assertTrue($this->introspect('api1', $accessToken)['active']);
        self::assertSame(['active' => false], $this->introspect('api1', $refreshToken));
        self::assertSame(['active' => false], $this->introspect('client2', $accessToken));
    }

    public function testIntrospectInactiveTokens(): void
    {
        [$expiredAccessToken, $expiredRefreshToken] = $this->issueTokens('client1', '-1 hour', '-1 hour');

        $this->accessTokenRepository->expects(self::never())->method('isAccessTokenRevoked');
        $this->refreshTokenRepository->expects(self::never())->method('isRefreshTokenRevoked');

        self::assertSame(['active' => false], $this->introspect('client1', $expiredAccessToken));
        self::assertSame(['active' => false], $this->introspect('client1', $expiredRefreshToken));
        self::assertSame(['active' => false], $this->introspect('client1', 'unknown'));
    }

    public function testIntrospectRevokedTokens(): void
    {
        [$accessToken, $refreshToken] = $this->issueTokens('client1');

        $this->accessTokenRepository->method('isAccessTokenRevoked')->willReturn(true);
        $this->refreshTokenRepository->method('isRefreshTokenRevoked')->willReturn(true);

        self::assertSame(['active' => false], $this->introspect('client1', $accessToken));
        self::assertSame(['active' => false], $this->introspect('client1', $refreshToken));
    }

    public function testIntrospectRefreshTokenWithoutSideEffects(): void
    {
        $this->refreshTokenRepository->expects(self::never())->method('isRefreshTokenRevoked');

        $this->server->setTokenIntrospectionHandler(new class () extends TokenIntrospectionHandler {
            protected function isRefreshTokenRevoked(string $refreshTokenId): bool
            {
                return $refreshTokenId !== 'refresh1';
            }
        });

        [, $refreshToken] = $this->issueTokens('client1');

        self::assertTrue($this->introspect('client1', $refreshToken)['active']);
        self::assertTrue($this->introspect('client1', $refreshToken)['active']);
    }

    public function testIntrospectRepositoryFailure(): void
    {
        [, $refreshToken] = $this->issueTokens('client1');

        $this->refreshTokenRepository->method('isRefreshTokenRevoked')->willThrowException(new RuntimeException('down'));

        $this->expectExceptionObject(new RuntimeException('down'));

        $this->introspect('client1', $refreshToken);
    }

    /**
     * @return array<string, array{non-empty-string}>
     */
    public static function clientProvider(): array
    {
        return ['confidential client' => ['client1'], 'public client' => ['public1']];
    }

    /**
     * @param non-empty-string $clientId
     */
    #[DataProvider('clientProvider')]
    public function testRevokeAccessToken(string $clientId): void
    {
        [$accessToken] = $this->issueTokens($clientId);

        $this->accessTokenRepository->expects(self::once())->method('revokeAccessToken')->with('access1');
        $this->refreshTokenRepository->expects(self::never())->method('revokeRefreshToken');

        $this->revoke($clientId, $accessToken);
    }

    /**
     * @param non-empty-string $clientId
     */
    #[DataProvider('clientProvider')]
    public function testRevokeRefreshToken(string $clientId): void
    {
        // The expired access token does not matter
        [, $refreshToken] = $this->issueTokens($clientId, '-1 hour');

        $this->refreshTokenRepository->expects(self::once())->method('revokeRefreshToken')->with('refresh1');
        $this->accessTokenRepository->expects(self::once())->method('revokeAccessToken')->with('access1');
        // Some repositories claim the token here
        $this->refreshTokenRepository->expects(self::never())->method('isRefreshTokenRevoked');

        $this->revoke($clientId, $refreshToken);
    }

    public function testRevokeExpiredRefreshTokenRevokesItsAccessToken(): void
    {
        [, $refreshToken] = $this->issueTokens('client1', '+1 hour', '-1 hour');

        $this->accessTokenRepository->expects(self::once())->method('revokeAccessToken')->with('access1');

        $this->revoke('client1', $refreshToken);
    }

    public function testRevokeWithWrongOrUnknownHint(): void
    {
        [$accessToken, $refreshToken] = $this->issueTokens('client1');

        $this->refreshTokenRepository->expects(self::exactly(2))->method('revokeRefreshToken')->with('refresh1');
        $this->accessTokenRepository->expects(self::exactly(4))->method('revokeAccessToken')->with('access1');

        $this->revoke('client1', $accessToken, 'refresh_token');
        $this->revoke('client1', $accessToken, 'foo');
        $this->revoke('client1', $refreshToken, 'access_token');
        $this->revoke('client1', $refreshToken, 'foo');
    }

    /**
     * @param non-empty-string $owner
     */
    #[DataProvider('foreignClientProvider')]
    public function testRevokeForeignTokens(string $owner, string $clientId): void
    {
        [$accessToken, $refreshToken] = $this->issueTokens($owner);

        $this->accessTokenRepository->expects(self::never())->method('revokeAccessToken');
        $this->refreshTokenRepository->expects(self::never())->method('revokeRefreshToken');

        $this->revoke($clientId, $accessToken);
        self::assertSame([], $this->events);
        $this->revoke($clientId, $refreshToken);
        self::assertSame([RequestEvent::REFRESH_TOKEN_CLIENT_FAILED], $this->events);
    }

    /**
     * @return array<string, array{non-empty-string, non-empty-string}>
     */
    public static function foreignClientProvider(): array
    {
        return [
            'confidential client' => ['client1', 'client2'],
            'public client' => ['public1', 'public2'],
            'public client, token of a confidential client' => ['client1', 'public1'],
        ];
    }

    public function testRevokeUnknownToken(): void
    {
        $this->accessTokenRepository->expects(self::never())->method('revokeAccessToken');
        $this->refreshTokenRepository->expects(self::never())->method('revokeRefreshToken');

        $this->revoke('client1', 'unknown');
    }

    /**
     * A resource server with a leeway or another clock may still accept the token.
     */
    public function testRevokeExpiredAccessToken(): void
    {
        [$accessToken] = $this->issueTokens('client1', '-1 second');

        self::assertSame(['active' => false], $this->introspect('client1', $accessToken));

        $this->accessTokenRepository->expects(self::once())->method('revokeAccessToken')->with('access1');

        $this->revoke('client1', $accessToken);
    }

    /**
     * The same validator on both endpoints has to accept such tokens for the revocation.
     */
    #[DataProvider('outsideValidityPeriodProvider')]
    public function testValidatorWithoutValidityPeriod(string $expiry, string $notBefore): void
    {
        $validator = new BearerTokenValidator($this->accessTokenRepository, new DateInterval('P100Y'));
        $introspectionHandler = new TokenIntrospectionHandler();
        $introspectionHandler->setBearerTokenValidator($validator);
        $this->server->setTokenIntrospectionHandler($introspectionHandler);
        $revocationHandler = new TokenRevocationHandler();
        $revocationHandler->setBearerTokenValidator($validator);
        $this->server->setTokenRevocationHandler($revocationHandler);

        $accessToken = Builder::new(new JoseEncoder(), ChainedFormatter::default())
            ->permittedFor('client1')
            ->identifiedBy('access1')
            ->canOnlyBeUsedAfter(new DateTimeImmutable($notBefore))
            ->expiresAt(new DateTimeImmutable($expiry))
            ->withClaim('scopes', [])
            ->getToken(new Sha256(), InMemory::file(__DIR__ . '/../Stubs/private.key'))
            ->toString();

        self::assertSame(['active' => false], $this->introspect('client1', $accessToken));

        $this->accessTokenRepository->expects(self::once())->method('revokeAccessToken')->with('access1');

        $this->revoke('client1', $accessToken);
    }

    /**
     * @return array<string, array{string, string}>
     */
    public static function outsideValidityPeriodProvider(): array
    {
        return [
            'expired' => ['-1 second', '-1 hour'],
            'not valid yet' => ['+2 hours', '+1 hour'],
        ];
    }

    public function testRevokeRepositoryFailureCanBeRetried(): void
    {
        [, $refreshToken] = $this->issueTokens('client1');

        $attempts = 0;
        $this->refreshTokenRepository->expects(self::exactly(2))->method('revokeRefreshToken')->with('refresh1');
        $this->accessTokenRepository->expects(self::exactly(2))->method('revokeAccessToken')->with('access1')
            ->willReturnCallback(static function () use (&$attempts): void {
                if (++$attempts === 1) {
                    throw new RuntimeException('down');
                }
            });

        try {
            $this->revoke('client1', $refreshToken);
            self::fail('The expected exception was not thrown');
        } catch (RuntimeException $exception) {
            self::assertSame('down', $exception->getMessage());
        }

        $this->revoke('client1', $refreshToken);
    }

    public function testRevokeAccessTokenWithoutIdentifier(): void
    {
        $validator = $this->createMock(BearerTokenValidatorInterface::class);
        $validator->method('validateBearerToken')->willReturn(['client_id' => 'client1']);

        $handler = new TokenRevocationHandler();
        $handler->setBearerTokenValidator($validator);
        $this->server->setTokenRevocationHandler($handler);

        $this->expectException(LogicException::class);

        $this->revoke('client1', 'token1');
    }

    public function testRevokeUnsupportedTokenType(): void
    {
        $this->server->setTokenRevocationHandler(new class () extends TokenRevocationHandler {
            /**
             * {@inheritdoc}
             */
            protected function resolveToken(ServerRequestInterface $request): array
            {
                return ['type' => 'foo', 'data' => ['client_id' => 'client1']];
            }
        });

        try {
            $this->revoke('client1', 'token1');
            self::fail('The expected exception was not thrown');
        } catch (OAuthServerException $exception) {
            self::assertSame(17, $exception->getCode());
            self::assertSame('unsupported_token_type', $exception->getErrorType());
            self::assertSame(400, $exception->getHttpStatusCode());
        }
    }

    public function testOpaqueAccessTokens(): void
    {
        $validator = new OpaqueTokenValidator();

        $introspectionHandler = new TokenIntrospectionHandler();
        $introspectionHandler->setBearerTokenValidator($validator);
        $this->server->setTokenIntrospectionHandler($introspectionHandler);

        $revocationHandler = new TokenRevocationHandler();
        $revocationHandler->setBearerTokenValidator($validator);
        $this->server->setTokenRevocationHandler($revocationHandler);

        $entity = new OpaqueAccessTokenEntity();
        [$accessToken, $refreshToken] = $this->issueTokens('client1', accessToken: $entity);
        $validator->add($entity);

        self::assertSame('opaque-access1', $accessToken);
        self::assertSame([
            'active' => true,
            'client_id' => 'client1',
            'token_type' => 'Bearer',
            'exp' => $entity->getExpiryDateTime()->getTimestamp(),
            'sub' => 'user1',
            'jti' => 'access1',
        ], $this->introspect('client1', $accessToken));
        self::assertSame(['active' => false], $this->introspect('client2', $accessToken));
        self::assertSame(['active' => false], $this->introspect('client1', 'opaque-unknown'));
        self::assertTrue($this->introspect('client1', $refreshToken)['active']);

        $this->accessTokenRepository->expects(self::once())->method('revokeAccessToken')->with('access1');

        $this->revoke('client2', $accessToken);
        $this->revoke('client1', 'opaque-unknown');
        $this->revoke('client1', $accessToken);
    }

    /**
     * @return array<string, mixed>
     */
    private function introspect(string $clientId, string $token): array
    {
        $response = $this->server->respondToTokenIntrospectionRequest(
            (new ServerRequest())->withParsedBody([
                'client_id' => $clientId,
                'client_secret' => 'secret',
                'token' => $token,
            ]),
            new Response()
        );

        self::assertSame(200, $response->getStatusCode());
        self::assertSame('no-store', $response->getHeaderLine('cache-control'));

        $body = json_decode((string) $response->getBody(), true);
        self::assertIsArray($body);

        return $body;
    }

    private function revoke(string $clientId, string $token, ?string $hint = null): void
    {
        $response = $this->server->respondToTokenRevocationRequest(
            (new ServerRequest())->withParsedBody([
                'client_id' => $clientId,
                'client_secret' => $clientId === 'public1' || $clientId === 'public2' ? null : 'secret',
                'token' => $token,
                'token_type_hint' => $hint,
            ]),
            new Response()
        );

        self::assertSame(200, $response->getStatusCode());
        self::assertSame('no-store', $response->getHeaderLine('cache-control'));
        self::assertSame('', (string) $response->getBody());
    }

    /**
     * Issue an access token and a refresh token the way the token endpoint does.
     *
     * @param non-empty-string $clientId
     *
     * @return array{string, string}
     */
    private function issueTokens(
        string $clientId,
        string $accessTokenExpiry = '+1 hour',
        string $refreshTokenExpiry = '+1 month',
        AccessTokenEntityInterface $accessToken = new AccessTokenEntity()
    ): array {
        $accessToken->setIdentifier('access1');
        $accessToken->setClient($this->createClient($clientId));
        $accessToken->setUserIdentifier('user1');
        $accessToken->setExpiryDateTime(new DateTimeImmutable($accessTokenExpiry));
        $accessToken->setPrivateKey(new CryptKey('file://' . __DIR__ . '/../Stubs/private.key'));

        $refreshToken = new RefreshTokenEntity();
        $refreshToken->setIdentifier('refresh1');
        $refreshToken->setAccessToken($accessToken);
        $refreshToken->setExpiryDateTime(new DateTimeImmutable($refreshTokenExpiry));

        $responseType = new BearerTokenResponse();
        $responseType->setEncryptionKey(self::ENCRYPTION_KEY);
        $responseType->setAccessToken($accessToken);
        $responseType->setRefreshToken($refreshToken);

        $body = json_decode((string) $responseType->generateHttpResponse(new Response())->getBody(), true);

        return [$body['access_token'], $body['refresh_token']];
    }

    /**
     * @param non-empty-string $identifier
     */
    private function createClient(string $identifier, bool $confidential = true): ClientEntity
    {
        $client = new ClientEntity();
        $client->setIdentifier($identifier);

        if ($confidential) {
            $client->setConfidential();
        }

        return $client;
    }
}
