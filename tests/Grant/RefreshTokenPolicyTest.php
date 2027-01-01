<?php

declare(strict_types=1);

namespace LeagueTests\Grant;

use DateInterval;
use DateTimeImmutable;
use Laminas\Diactoros\Response;
use Laminas\Diactoros\ServerRequest;
use League\OAuth2\Server\CryptKey;
use League\OAuth2\Server\Entities\ClientEntityInterface;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\Grant\AbstractGrant;
use League\OAuth2\Server\Grant\AuthCodeGrant;
use League\OAuth2\Server\Grant\DeviceCodeGrant;
use League\OAuth2\Server\Grant\PasswordGrant;
use League\OAuth2\Server\Grant\RefreshTokenGrant;
use League\OAuth2\Server\Repositories\AccessTokenRepositoryInterface;
use League\OAuth2\Server\Repositories\AuthCodeRepositoryInterface;
use League\OAuth2\Server\Repositories\ClientRepositoryInterface;
use League\OAuth2\Server\Repositories\DeviceCodeRepositoryInterface;
use League\OAuth2\Server\Repositories\RefreshTokenRepositoryInterface;
use League\OAuth2\Server\Repositories\ScopeRepositoryInterface;
use League\OAuth2\Server\Repositories\UserRepositoryInterface;
use League\OAuth2\Server\RequestEvent;
use League\OAuth2\Server\ResponseTypes\BearerTokenResponse;
use LeagueTests\Stubs\AccessTokenEntity;
use LeagueTests\Stubs\ClientEntity;
use LeagueTests\Stubs\CryptTraitStub;
use LeagueTests\Stubs\DeviceCodeEntity;
use LeagueTests\Stubs\RefreshTokenPolicyRepository;
use LeagueTests\Stubs\ScopeEntity;
use LeagueTests\Stubs\UserEntity;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use RuntimeException;

use function array_column;
use function array_map;
use function implode;
use function in_array;
use function json_decode;
use function json_encode;
use function time;

class RefreshTokenPolicyTest extends TestCase
{
    private const DEVICE_CODE_GRANT = 'urn:ietf:params:oauth:grant-type:device_code';

    private CryptTraitStub $cryptStub;

    private bool $refreshTokenEventEmitted = false;

    /** @var string[] */
    private array $revokedAccessTokens = [];

    protected function setUp(): void
    {
        $this->cryptStub = new CryptTraitStub();
    }

    /**
     * @return array<string, array{string}>
     */
    public static function grantTypeProvider(): array
    {
        return [
            'authorization code' => ['authorization_code'],
            'device code'        => [self::DEVICE_CODE_GRANT],
            'password'           => ['password'],
            'refresh token'      => ['refresh_token'],
        ];
    }

    #[DataProvider('grantTypeProvider')]
    public function testRefreshTokenIsIssuedIfAllowed(string $grantType): void
    {
        $repository = new RefreshTokenPolicyRepository(self::requireOfflineAccess(...));

        $response = $this->requestToken($grantType, $repository, ['read', 'offline_access']);

        self::assertArrayHasKey('access_token', $response);
        self::assertArrayHasKey('refresh_token', $response);
        self::assertCount(1, $repository->persisted);
        self::assertTrue($this->refreshTokenEventEmitted);

        self::assertCount(1, $repository->policyCalls);
        [$accessToken, $scopeIdentifiers, $calledGrantType] = $repository->policyCalls[0];
        self::assertSame($repository->persisted[0]->getAccessToken(), $accessToken);
        self::assertSame('foo', $accessToken->getClient()->getIdentifier());
        self::assertSame('123', $accessToken->getUserIdentifier());
        self::assertSame(['read', 'offline_access'], $scopeIdentifiers);
        self::assertSame($grantType, $calledGrantType);
    }

    #[DataProvider('grantTypeProvider')]
    public function testRefreshTokenIsNotCreatedIfRefused(string $grantType): void
    {
        $repository = new RefreshTokenPolicyRepository(self::requireOfflineAccess(...));

        $response = $this->requestToken($grantType, $repository, ['read']);

        self::assertArrayHasKey('access_token', $response);
        self::assertArrayNotHasKey('refresh_token', $response);
        self::assertCount(1, $repository->policyCalls);
        self::assertSame(0, $repository->created);
        self::assertSame([], $repository->persisted);
        self::assertFalse($this->refreshTokenEventEmitted);
    }

    public function testPolicyCannotGrantMoreThanTheClientMayHave(): void
    {
        $client = $this->getMockBuilder(ClientEntity::class)->onlyMethods(['supportsGrantType'])->getMock();
        $client->method('supportsGrantType')->willReturnCallback(
            static fn (string $grantType): bool => $grantType !== 'refresh_token'
        );
        $client->setIdentifier('foo');

        $repository = new RefreshTokenPolicyRepository(static fn (): bool => true);

        $response = $this->requestToken('password', $repository, ['read'], $client);

        self::assertArrayNotHasKey('refresh_token', $response);
        self::assertSame([], $repository->policyCalls);
        self::assertSame(0, $repository->created);
    }

    public function testRepositoryCanStillReturnNoRefreshToken(): void
    {
        $repository = new RefreshTokenPolicyRepository(static fn (): bool => true, false);

        $response = $this->requestToken('password', $repository, ['read']);

        self::assertArrayNotHasKey('refresh_token', $response);
        self::assertSame([], $repository->persisted);
    }

    /**
     * @return array<string, array{bool}>
     */
    public static function rotationProvider(): array
    {
        return ['rotation on' => [true], 'rotation off' => [false]];
    }

    #[DataProvider('rotationProvider')]
    public function testRefusalOnRefreshEndsTheSession(bool $rotation): void
    {
        $repository = new RefreshTokenPolicyRepository(static fn (): bool => false);
        $grant = $this->createGrant('refresh_token', $repository, ['read']);
        $grant->revokeRefreshTokens($rotation);
        $request = $this->createRequest('refresh_token', ['read']);

        $response = $this->respond($grant, $request);

        self::assertArrayHasKey('access_token', $response);
        self::assertArrayNotHasKey('refresh_token', $response);
        self::assertSame(['old-refresh-token'], $repository->revoked);
        self::assertSame(['old-access-token'], $this->revokedAccessTokens);

        // The old refresh token must not be usable either
        try {
            $this->respond($grant, $request);
            self::fail('The old refresh token was accepted');
        } catch (OAuthServerException $exception) {
            self::assertSame('invalid_grant', $exception->getErrorType());
        }

        // Without rotation, the policy also decides about the old token
        self::assertCount($rotation ? 1 : 2, $repository->policyCalls);
    }

    #[DataProvider('rotationProvider')]
    public function testPermissionOnRefreshLeavesRotationAsConfigured(bool $rotation): void
    {
        $repository = new RefreshTokenPolicyRepository(static fn (): bool => true);
        $grant = $this->createGrant('refresh_token', $repository, ['read']);
        $grant->revokeRefreshTokens($rotation);

        $response = $this->respond($grant, $this->createRequest('refresh_token', ['read']));

        self::assertArrayHasKey('refresh_token', $response);
        self::assertSame($rotation ? ['old-refresh-token'] : [], $repository->revoked);
        self::assertCount(1, $repository->policyCalls);
    }

    /**
     * RFC 6749, section 6: a request for fewer scopes is only about the access token.
     */
    public function testOldRefreshTokenStaysValidIfOnlyTheRequestHasTooFewScopes(): void
    {
        $repository = new RefreshTokenPolicyRepository(self::requireOfflineAccess(...));
        $grant = $this->createGrant('refresh_token', $repository, ['read', 'offline_access']);
        $grant->revokeRefreshTokens(false);

        $response = $this->respond(
            $grant,
            $this->createRequest('refresh_token', ['read', 'offline_access'], ['scope' => 'read'])
        );

        self::assertArrayNotHasKey('refresh_token', $response);
        self::assertSame([], $repository->revoked);
        self::assertSame([['read'], ['read', 'offline_access']], array_column($repository->policyCalls, 1));

        $response = $this->respond($grant, $this->createRequest('refresh_token', ['read', 'offline_access']));

        self::assertArrayHasKey('refresh_token', $response);
    }

    public function testOldRefreshTokenIsRevokedIfOnlyItsOwnScopesAreRefused(): void
    {
        $repository = new RefreshTokenPolicyRepository(
            static fn (array $scopeIdentifiers): bool => !in_array('admin', $scopeIdentifiers, true)
        );
        $grant = $this->createGrant('refresh_token', $repository, ['read', 'admin']);
        $grant->revokeRefreshTokens(false);

        $response = $this->respond(
            $grant,
            $this->createRequest('refresh_token', ['read', 'admin'], ['scope' => 'read'])
        );

        self::assertArrayHasKey('refresh_token', $response);
        self::assertSame(['old-refresh-token'], $repository->revoked);
    }

    public function testOldRefreshTokenStaysValidIfThePolicyAllowsButNoneIsCreated(): void
    {
        $repository = new RefreshTokenPolicyRepository(static fn (): bool => true, false);
        $grant = $this->createGrant('refresh_token', $repository, ['read']);
        $grant->revokeRefreshTokens(false);

        $response = $this->respond($grant, $this->createRequest('refresh_token', ['read']));

        self::assertArrayNotHasKey('refresh_token', $response);
        self::assertSame([], $repository->revoked);
    }

    public function testOldRefreshTokenStaysValidWithoutPolicyAndRotation(): void
    {
        $repository = $this->createMock(RefreshTokenRepositoryInterface::class);
        $repository->method('getNewRefreshToken')->willReturn(null);
        $repository->expects(self::never())->method('revokeRefreshToken');

        $grant = $this->createGrant('refresh_token', $repository, ['read']);
        $grant->revokeRefreshTokens(false);

        $response = $this->respond($grant, $this->createRequest('refresh_token', ['read']));

        self::assertArrayNotHasKey('refresh_token', $response);
    }

    public function testPolicyGetsTheScopesOfTheNewRefreshToken(): void
    {
        $repository = new RefreshTokenPolicyRepository(static fn (): bool => true);
        $grant = $this->createGrant('refresh_token', $repository, ['read', 'offline_access']);

        $response = $this->respond(
            $grant,
            $this->createRequest('refresh_token', ['read', 'offline_access'], ['scope' => 'read'])
        );

        $newRefreshToken = json_decode($this->cryptStub->doDecrypt($response['refresh_token']), true);

        self::assertSame($newRefreshToken['scopes'], $repository->policyCalls[0][1]);
    }

    public function testExceptionOfThePolicyPreventsTheResponse(): void
    {
        $repository = new RefreshTokenPolicyRepository(
            static fn (): bool => throw new RuntimeException('Policy unavailable')
        );

        $this->expectExceptionObject(new RuntimeException('Policy unavailable'));

        try {
            $this->requestToken('password', $repository, ['read']);
        } finally {
            self::assertSame(0, $repository->created);
        }
    }

    /**
     * @param string[] $scopeIdentifiers
     */
    private static function requireOfflineAccess(array $scopeIdentifiers): bool
    {
        return in_array('offline_access', $scopeIdentifiers, true);
    }

    /**
     * @param non-empty-string[] $scopes
     *
     * @return array<string, mixed>
     */
    private function requestToken(
        string $grantType,
        RefreshTokenRepositoryInterface $repository,
        array $scopes,
        ?ClientEntityInterface $client = null
    ): array {
        return $this->respond(
            $this->createGrant($grantType, $repository, $scopes, $client),
            $this->createRequest($grantType, $scopes)
        );
    }

    /**
     * @return array<string, mixed>
     */
    private function respond(AbstractGrant $grant, ServerRequest $request): array
    {
        $responseType = new BearerTokenResponse();
        $responseType->setPrivateKey(new CryptKey('file://' . __DIR__ . '/../Stubs/private.key'));
        $responseType->setEncryptionKey($this->cryptStub->getKey());

        $response = $grant->respondToAccessTokenRequest($request, $responseType, new DateInterval('PT5M'))
            ->generateHttpResponse(new Response());

        return json_decode((string) $response->getBody(), true);
    }

    /**
     * @param non-empty-string[] $scopes
     */
    private function createGrant(
        string $grantType,
        RefreshTokenRepositoryInterface $repository,
        array $scopes,
        ?ClientEntityInterface $client = null
    ): AbstractGrant {
        if ($client === null) {
            $client = new ClientEntity();
            $client->setIdentifier('foo');
            $client->setRedirectUri('https://client.example.com/callback');
            $client->setConfidential();
        }

        $clientRepository = $this->createMock(ClientRepositoryInterface::class);
        $clientRepository->method('getClientEntity')->willReturn($client);
        $clientRepository->method('validateClient')->willReturn(true);

        $scopeRepository = $this->createMock(ScopeRepositoryInterface::class);
        $scopeRepository->method('getScopeEntityByIdentifier')->willReturnCallback(self::createScope(...));
        $scopeRepository->method('finalizeScopes')->willReturnArgument(0);

        $accessTokenRepository = $this->createMock(AccessTokenRepositoryInterface::class);
        $accessTokenRepository->method('getNewToken')->willReturnCallback(
            static function (ClientEntityInterface $client, array $scopes, ?string $userIdentifier): AccessTokenEntity {
                $accessToken = new AccessTokenEntity();
                $accessToken->setClient($client);
                array_map($accessToken->addScope(...), $scopes);

                if ($userIdentifier !== null && $userIdentifier !== '') {
                    $accessToken->setUserIdentifier($userIdentifier);
                }

                return $accessToken;
            }
        );
        $accessTokenRepository->method('revokeAccessToken')->willReturnCallback(
            function (string $tokenId): void {
                $this->revokedAccessTokens[] = $tokenId;
            }
        );

        $grant = match ($grantType) {
            'authorization_code' => new AuthCodeGrant(
                $this->createMock(AuthCodeRepositoryInterface::class),
                $repository,
                new DateInterval('PT10M')
            ),
            self::DEVICE_CODE_GRANT => $this->createDeviceCodeGrant($repository, $client, $scopes),
            'password' => $this->createPasswordGrant($repository),
            default => new RefreshTokenGrant($repository),
        };

        $grant->setClientRepository($clientRepository);
        $grant->setScopeRepository($scopeRepository);
        $grant->setAccessTokenRepository($accessTokenRepository);
        $grant->setDefaultScope('');
        $grant->setEncryptionKey($this->cryptStub->getKey());
        $grant->setPrivateKey(new CryptKey('file://' . __DIR__ . '/../Stubs/private.key'));
        $grant->getListenerRegistry()->subscribeTo(RequestEvent::REFRESH_TOKEN_ISSUED, function (): void {
            $this->refreshTokenEventEmitted = true;
        });

        return $grant;
    }

    /**
     * @param non-empty-string[] $scopes
     */
    private function createDeviceCodeGrant(
        RefreshTokenRepositoryInterface $repository,
        ClientEntityInterface $client,
        array $scopes
    ): DeviceCodeGrant {
        $deviceCode = new DeviceCodeEntity();
        $deviceCode->setIdentifier('device-code');
        $deviceCode->setUserCode('123456');
        $deviceCode->setUserIdentifier('123');
        $deviceCode->setUserApproved(true);
        $deviceCode->setClient($client);
        $deviceCode->setExpiryDateTime(new DateTimeImmutable('+1 hour'));
        array_map($deviceCode->addScope(...), array_map(self::createScope(...), $scopes));

        $deviceCodeRepository = $this->createMock(DeviceCodeRepositoryInterface::class);
        $deviceCodeRepository->method('getDeviceCodeEntityByDeviceCode')->willReturn($deviceCode);

        return new DeviceCodeGrant(
            $deviceCodeRepository,
            $repository,
            new DateInterval('PT10M'),
            'https://auth.example.com/device'
        );
    }

    private function createPasswordGrant(RefreshTokenRepositoryInterface $repository): PasswordGrant
    {
        $user = new UserEntity();
        $user->setIdentifier('123');

        $userRepository = $this->createMock(UserRepositoryInterface::class);
        $userRepository->method('getUserEntityByUserCredentials')->willReturn($user);

        return new PasswordGrant($userRepository, $repository);
    }

    /**
     * @param non-empty-string[]    $scopes
     * @param array<string, string> $parameters
     */
    private function createRequest(string $grantType, array $scopes, array $parameters = []): ServerRequest
    {
        $parameters += [
            'grant_type'    => $grantType,
            'client_id'     => 'foo',
            'client_secret' => 'bar',
        ];

        $parameters += match ($grantType) {
            'authorization_code' => [
                'redirect_uri' => 'https://client.example.com/callback',
                'code'         => $this->encryptPayload([
                    'client_id'    => 'foo',
                    'redirect_uri' => 'https://client.example.com/callback',
                    'auth_code_id' => 'auth-code',
                    'scopes'       => $scopes,
                    'user_id'      => '123',
                    'expire_time'  => time() + 3600,
                ]),
            ],
            self::DEVICE_CODE_GRANT => ['device_code' => 'device-code'],
            'password' => ['username' => 'foo', 'password' => 'bar', 'scope' => implode(' ', $scopes)],
            default => [
                'refresh_token' => $this->encryptPayload([
                    'client_id'        => 'foo',
                    'refresh_token_id' => 'old-refresh-token',
                    'access_token_id'  => 'old-access-token',
                    'scopes'           => $scopes,
                    'user_id'          => '123',
                    'expire_time'      => time() + 3600,
                ]),
            ],
        };

        return (new ServerRequest())->withParsedBody($parameters);
    }

    /**
     * @param array<string, mixed> $payload
     */
    private function encryptPayload(array $payload): string
    {
        return $this->cryptStub->doEncrypt((string) json_encode($payload));
    }

    /**
     * @param non-empty-string $identifier
     */
    private static function createScope(string $identifier): ScopeEntity
    {
        $scope = new ScopeEntity();
        $scope->setIdentifier($identifier);

        return $scope;
    }
}
