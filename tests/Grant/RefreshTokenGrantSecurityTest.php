<?php

declare(strict_types=1);

namespace LeagueTests\Grant;

use Closure;
use DateInterval;
use Laminas\Diactoros\ServerRequest;
use League\OAuth2\Server\CryptKey;
use League\OAuth2\Server\Entities\AccessTokenEntityInterface;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\Grant\RefreshTokenGrant;
use League\OAuth2\Server\Repositories\AccessTokenRepositoryInterface;
use League\OAuth2\Server\Repositories\ClientRepositoryInterface;
use League\OAuth2\Server\Repositories\ScopeRepositoryInterface;
use League\OAuth2\Server\RequestEvent;
use League\OAuth2\Server\RequestRefreshTokenReusedEvent;
use LeagueTests\Stubs\AccessTokenEntity;
use LeagueTests\Stubs\ClaimingRefreshTokenRepository;
use LeagueTests\Stubs\ClientEntity;
use LeagueTests\Stubs\CryptTraitStub;
use LeagueTests\Stubs\InMemoryRefreshTokenRepository;
use LeagueTests\Stubs\ScopeEntity;
use LeagueTests\Stubs\StubResponseType;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use RuntimeException;

use function count;
use function json_encode;
use function time;

/**
 * Covers the measures from RFC 9700 (OAuth 2.0 Security Best Current Practice) for the refresh token grant.
 */
class RefreshTokenGrantSecurityTest extends TestCase
{
    private CryptTraitStub $cryptStub;

    private ClientEntity $client;

    /**
     * Called whenever scopes are finalized, which is after the revoked check and before the token is claimed.
     */
    private ?Closure $onFinalizeScopes = null;

    /**
     * @var AccessTokenEntityInterface[]
     */
    private array $accessTokens = [];

    /**
     * @var string[]
     */
    private array $revokedAccessTokens = [];

    /**
     * @var RequestRefreshTokenReusedEvent[]
     */
    private array $reusedEvents = [];

    public function setUp(): void
    {
        $this->cryptStub = new CryptTraitStub();

        $this->client = new ClientEntity();
        $this->client->setIdentifier('foo');
        $this->client->setRedirectUri('https://foo/bar');
        $this->client->setConfidential();
    }

    public function testClaimedTokenIsUsedOnce(): void
    {
        $repository = new ClaimingRefreshTokenRepository();

        $this->refresh($this->createGrant($repository), $this->createTokenRequest());

        self::assertSame(['refresh-id'], $repository->claims);
        self::assertTrue($repository->isRefreshTokenRevoked('refresh-id'));
        self::assertCount(1, $repository->persisted);
        self::assertCount(1, $this->accessTokens);
        self::assertSame(['access-id'], $this->revokedAccessTokens);
        self::assertSame([], $this->reusedEvents);
    }

    public function testConcurrentRefreshesPersistOneToken(): void
    {
        $repository = new ClaimingRefreshTokenRepository();
        $grant = $this->createGrant($repository);

        $this->assertRevoked(fn () => $this->refreshConcurrently($grant, $this->createTokenRequest()));

        self::assertSame(['refresh-id', 'refresh-id'], $repository->claims);
        self::assertCount(1, $this->accessTokens);
        self::assertCount(1, $repository->persisted);
        self::assertSame(['access-id'], $this->revokedAccessTokens);
        self::assertCount(1, $this->reusedEvents);
        self::assertSame('refresh-id', $this->reusedEvents[0]->getRefreshTokenId());
    }

    /**
     * Shows that the interleaving above is the one that matters: without the optional interface both requests succeed.
     */
    public function testConcurrentRefreshesWithoutClaimAreUnchanged(): void
    {
        $repository = new InMemoryRefreshTokenRepository();

        $this->refreshConcurrently($this->createGrant($repository), $this->createTokenRequest());

        self::assertCount(2, $this->accessTokens);
        self::assertCount(2, $repository->persisted);
        self::assertSame([], $this->reusedEvents);
    }

    public function testTokenIsNotClaimedWithoutRotation(): void
    {
        $repository = new ClaimingRefreshTokenRepository();
        $grant = $this->createGrant($repository);
        $grant->revokeRefreshTokens(false);

        $this->refresh($grant, $this->createTokenRequest());
        $this->refresh($grant, $this->createTokenRequest());

        self::assertSame([], $repository->claims);
        self::assertSame([], $repository->revoked);
        self::assertCount(2, $this->accessTokens);
        self::assertSame([], $this->reusedEvents);
    }

    /**
     * @param array<string, mixed>  $payload
     * @param array<string, string> $parameters
     */
    #[DataProvider('invalidRequestProvider')]
    public function testInvalidRequestDoesNotClaimToken(array $payload, array $parameters): void
    {
        $repository = new ClaimingRefreshTokenRepository();
        $grant = $this->createGrant($repository);

        $this->assertRejected(fn () => $this->refresh($grant, $this->createTokenRequest($payload, $parameters)));

        self::assertSame([], $repository->claims);
        self::assertSame([], $repository->revoked);
        self::assertSame([], $this->revokedAccessTokens);
        self::assertSame([], $this->accessTokens);
        self::assertSame([], $this->reusedEvents);
    }

    /**
     * @return array<string, array{array<string, mixed>, array<string, string>}>
     */
    public static function invalidRequestProvider(): array
    {
        return [
            'client credentials' => [[], ['client_secret' => 'wrong']],
            'other client'       => [['client_id' => 'bar'], []],
            'expired'            => [['expire_time' => time() - 1], []],
            'unknown scope'      => [[], ['scope' => 'unknown']],
            'additional scope'   => [[], ['scope' => 'basic email']],
        ];
    }

    /**
     * @param array<string, mixed>  $payload
     * @param array<string, string> $parameters
     */
    #[DataProvider('otherClientProvider')]
    public function testOtherClientDoesNotReportReuse(array $payload, array $parameters): void
    {
        $repository = new InMemoryRefreshTokenRepository();
        $repository->revoked[] = 'refresh-id';
        $grant = $this->createGrant($repository);

        $this->assertRejected(fn () => $this->refresh($grant, $this->createTokenRequest($payload, $parameters)));

        self::assertSame([], $this->reusedEvents);
    }

    /**
     * @return array<string, array{array<string, mixed>, array<string, string>}>
     */
    public static function otherClientProvider(): array
    {
        return [
            'client credentials' => [[], ['client_secret' => 'wrong']],
            'other client'       => [['client_id' => 'bar'], []],
        ];
    }

    #[DataProvider('userIdProvider')]
    public function testReplayReportsIdentifiers(string|int|null $userId, ?string $expectedUserId): void
    {
        $grant = $this->createGrant(new InMemoryRefreshTokenRepository());
        $request = $this->createTokenRequest(['user_id' => $userId]);

        $this->refresh($grant, $request);
        $this->assertRevoked(fn () => $this->refresh($grant, $request));

        self::assertCount(1, $this->accessTokens);
        self::assertCount(1, $this->reusedEvents);

        $event = $this->reusedEvents[0];
        self::assertSame(RequestEvent::REFRESH_TOKEN_REUSED, $event->eventName());
        self::assertSame($request, $event->getRequest());
        self::assertSame('refresh-id', $event->getRefreshTokenId());
        self::assertSame('access-id', $event->getAccessTokenId());
        self::assertSame('foo', $event->getClientId());
        self::assertSame($expectedUserId, $event->getUserId());
    }

    /**
     * @return array<string, array{string|int|null, string|null}>
     */
    public static function userIdProvider(): array
    {
        return [
            'string'  => ['123', '123'],
            'integer' => [123, '123'],
            'none'    => [null, null],
        ];
    }

    private function createGrant(InMemoryRefreshTokenRepository $refreshTokenRepository): RefreshTokenGrant
    {
        $clientRepository = self::createStub(ClientRepositoryInterface::class);
        $clientRepository->method('getClientEntity')->willReturn($this->client);
        $clientRepository->method('validateClient')->willReturnCallback(
            static fn (string $clientId, ?string $clientSecret) => $clientSecret === 'bar'
        );

        $scopeRepository = self::createStub(ScopeRepositoryInterface::class);
        $scopeRepository->method('getScopeEntityByIdentifier')->willReturnCallback(
            static function (string $identifier): ?ScopeEntity {
                if ($identifier === '' || $identifier === 'unknown') {
                    return null;
                }

                $scope = new ScopeEntity();
                $scope->setIdentifier($identifier);

                return $scope;
            }
        );
        $scopeRepository->method('finalizeScopes')->willReturnCallback(function (array $scopes): array {
            if ($this->onFinalizeScopes !== null) {
                ($this->onFinalizeScopes)();
            }

            return $scopes;
        });

        $accessTokenRepository = self::createStub(AccessTokenRepositoryInterface::class);
        $accessTokenRepository->method('getNewToken')->willReturnCallback(function (): AccessTokenEntity {
            $accessToken = new AccessTokenEntity();
            $accessToken->setClient($this->client);

            return $accessToken;
        });
        $accessTokenRepository->method('persistNewAccessToken')->willReturnCallback(
            function (AccessTokenEntityInterface $accessToken): void {
                $this->accessTokens[] = $accessToken;
            }
        );
        $accessTokenRepository->method('revokeAccessToken')->willReturnCallback(function (string $tokenId): void {
            $this->revokedAccessTokens[] = $tokenId;
        });

        $grant = new RefreshTokenGrant($refreshTokenRepository);
        $grant->setClientRepository($clientRepository);
        $grant->setScopeRepository($scopeRepository);
        $grant->setAccessTokenRepository($accessTokenRepository);
        $grant->setEncryptionKey($this->cryptStub->getKey());
        $grant->setPrivateKey(new CryptKey('file://' . __DIR__ . '/../Stubs/private.key'));
        $grant->getListenerRegistry()->subscribeTo(
            RequestEvent::REFRESH_TOKEN_REUSED,
            function (object $event): void {
                self::assertInstanceOf(RequestRefreshTokenReusedEvent::class, $event);
                $this->reusedEvents[] = $event;
            }
        );

        return $grant;
    }

    /**
     * @param array<string, mixed>  $payload    Overrides for the decrypted refresh token
     * @param array<string, string> $parameters Overrides for the request
     */
    private function createTokenRequest(array $payload = [], array $parameters = []): ServerRequest
    {
        return (new ServerRequest())->withParsedBody($parameters + [
            'grant_type'    => 'refresh_token',
            'client_id'     => 'foo',
            'client_secret' => 'bar',
            'refresh_token' => $this->cryptStub->doEncrypt(json_encode($payload + [
                'client_id'        => 'foo',
                'refresh_token_id' => 'refresh-id',
                'access_token_id'  => 'access-id',
                'scopes'           => ['basic'],
                'user_id'          => '123',
                'expire_time'      => time() + 3600,
            ], JSON_THROW_ON_ERROR)),
        ]);
    }

    private function refresh(RefreshTokenGrant $grant, ServerRequest $request): void
    {
        $grant->respondToAccessTokenRequest($request, new StubResponseType(), new DateInterval('PT5M'));
    }

    /**
     * Use the same refresh token twice, where the second request runs after the first one passed the revoked check, but
     * before the first one issues its tokens.
     */
    private function refreshConcurrently(RefreshTokenGrant $grant, ServerRequest $request): void
    {
        $this->onFinalizeScopes = function () use ($grant, $request): void {
            $this->onFinalizeScopes = null;
            $this->refresh($grant, $request);

            if (count($this->accessTokens) !== 1) {
                throw new RuntimeException('The second request should have been successful');
            }
        };

        $this->refresh($grant, $request);
    }

    private function assertRevoked(Closure $callback): void
    {
        $exception = $this->assertRejected($callback);
        self::assertSame('invalid_grant', $exception->getErrorType());
        self::assertSame('Token has been revoked', $exception->getHint());
    }

    private function assertRejected(Closure $callback): OAuthServerException
    {
        try {
            $callback();
        } catch (OAuthServerException $exception) {
            return $exception;
        }

        self::fail('The request should have been rejected');
    }
}
