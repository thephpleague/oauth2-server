<?php

declare(strict_types=1);

namespace LeagueTests\DPoP;

use Closure;
use DateInterval;
use DateTimeImmutable;
use Laminas\Diactoros\Response;
use Laminas\Diactoros\ServerRequest;
use Lcobucci\JWT\Encoding\JoseEncoder;
use Lcobucci\JWT\Token\Parser;
use Lcobucci\JWT\UnencryptedToken;
use League\OAuth2\Server\AuthorizationServer;
use League\OAuth2\Server\CryptKey;
use League\OAuth2\Server\DPoP\DPoPProofValidator;
use League\OAuth2\Server\Entities\AccessTokenEntityInterface;
use League\OAuth2\Server\Entities\ClientEntityInterface;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\Grant\AbstractGrant;
use League\OAuth2\Server\Grant\AuthCodeGrant;
use League\OAuth2\Server\Grant\ClientCredentialsGrant;
use League\OAuth2\Server\Grant\DeviceCodeGrant;
use League\OAuth2\Server\Grant\GrantTypeInterface;
use League\OAuth2\Server\Grant\ImplicitGrant;
use League\OAuth2\Server\Grant\PasswordGrant;
use League\OAuth2\Server\Grant\RefreshTokenGrant;
use League\OAuth2\Server\Middleware\AuthorizationServerMiddleware;
use League\OAuth2\Server\Repositories\AccessTokenRepositoryInterface;
use League\OAuth2\Server\Repositories\AuthCodeRepositoryInterface;
use League\OAuth2\Server\Repositories\ClientRepositoryInterface;
use League\OAuth2\Server\Repositories\DeviceCodeRepositoryInterface;
use League\OAuth2\Server\Repositories\RefreshTokenRepositoryInterface;
use League\OAuth2\Server\Repositories\ScopeRepositoryInterface;
use League\OAuth2\Server\Repositories\UserRepositoryInterface;
use League\OAuth2\Server\RequestTypes\AuthorizationRequest;
use League\OAuth2\Server\RequestTypes\AuthorizationRequestInterface;
use League\OAuth2\Server\ResponseTypes\BearerTokenResponse;
use League\OAuth2\Server\ResponseTypes\RedirectResponse;
use League\OAuth2\Server\ResponseTypes\ResponseTypeInterface;
use LeagueTests\Stubs\AccessTokenEntity;
use LeagueTests\Stubs\AuthCodeEntity;
use LeagueTests\Stubs\ClientEntity;
use LeagueTests\Stubs\DeviceCodeEntity;
use LeagueTests\Stubs\DPoPAccessTokenEntity;
use LeagueTests\Stubs\DPoPClientEntity;
use LeagueTests\Stubs\DPoPKey;
use LeagueTests\Stubs\FixedDPoPNonceRepository;
use LeagueTests\Stubs\InMemoryDPoPProofRepository;
use LeagueTests\Stubs\OverriddenIssueAccessTokenTrait;
use LeagueTests\Stubs\RefreshTokenEntity;
use LeagueTests\Stubs\ScopeEntity;
use LeagueTests\Stubs\StubResponseType;
use LeagueTests\Stubs\UserEntity;
use LogicException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Message\StreamInterface;

use function in_array;
use function json_decode;
use function json_encode;
use function parse_str;
use function parse_url;
use function str_repeat;

use const JSON_THROW_ON_ERROR;
use const PHP_URL_QUERY;

class DPoPAuthorizationServerTest extends TestCase
{
    private const TOKEN_URI = 'https://auth.example.com/token';
    private const REDIRECT_URI = 'https://client.example.com/cb';

    private DPoPKey $key;

    private ClientEntity $client;

    private bool $entitySupportsDPoP = true;

    private ?ResponseTypeInterface $responseType = null;

    /**
     * Everything that has been revoked
     *
     * @var list<string>
     */
    private array $revoked = [];

    /**
     * @var list<AccessTokenEntityInterface>
     */
    private array $persistedAccessTokens = [];

    private ?DeviceCodeEntity $deviceCode = null;

    private InMemoryDPoPProofRepository $proofRepository;

    private bool $clientAuthenticates = true;

    protected function setUp(): void
    {
        $this->key = new DPoPKey();
        $this->proofRepository = new InMemoryDPoPProofRepository();
        $this->client = $this->createClient(new ClientEntity(), false);
    }

    /**
     * @template T of ClientEntity
     *
     * @param T $client
     *
     * @return T
     */
    private function createClient(ClientEntity $client, bool $confidential): ClientEntity
    {
        $client->setIdentifier('client');
        $client->setRedirectUri(self::REDIRECT_URI);

        if ($confidential) {
            $client->setConfidential();
        }

        return $client;
    }

    private function createServer(?DPoPProofValidator $proofValidator, bool $required = false): AuthorizationServer
    {
        $clientRepository = $this->createMock(ClientRepositoryInterface::class);
        $clientRepository->method('getClientEntity')->willReturnCallback(fn (): ClientEntityInterface => $this->client);
        $clientRepository->method('validateClient')->willReturnCallback(fn (): bool => $this->clientAuthenticates);

        $scope = new ScopeEntity();
        $scope->setIdentifier('read');
        $scopeRepository = $this->createMock(ScopeRepositoryInterface::class);
        $scopeRepository->method('getScopeEntityByIdentifier')->willReturn($scope);
        $scopeRepository->method('finalizeScopes')->willReturnArgument(0);

        $accessTokenRepository = $this->createMock(AccessTokenRepositoryInterface::class);
        $accessTokenRepository->method('getNewToken')->willReturnCallback(
            function (ClientEntityInterface $client, array $scopes, ?string $userIdentifier): AccessTokenEntityInterface {
                $token = $this->entitySupportsDPoP ? new DPoPAccessTokenEntity() : new AccessTokenEntity();
                $token->setClient($client);

                if ($userIdentifier !== null && $userIdentifier !== '') {
                    $token->setUserIdentifier($userIdentifier);
                }

                foreach ($scopes as $scope) {
                    $token->addScope($scope);
                }

                return $token;
            }
        );
        $accessTokenRepository->method('persistNewAccessToken')->willReturnCallback(
            function (AccessTokenEntityInterface $token): void {
                $this->persistedAccessTokens[] = clone $token;
            }
        );
        $accessTokenRepository->method('revokeAccessToken')->willReturnCallback(
            function (string $id): void {
                $this->revoked[] = $id;
            }
        );

        $refreshTokenRepository = $this->createMock(RefreshTokenRepositoryInterface::class);
        $refreshTokenRepository->method('getNewRefreshToken')->willReturnCallback(
            static fn (): RefreshTokenEntity => new RefreshTokenEntity()
        );
        $refreshTokenRepository->method('revokeRefreshToken')->willReturnCallback(
            function (string $id): void {
                $this->revoked[] = $id;
            }
        );
        $refreshTokenRepository->method('isRefreshTokenRevoked')->willReturnCallback(
            fn (string $id): bool => in_array($id, $this->revoked, true)
        );

        $authCodeRepository = $this->createMock(AuthCodeRepositoryInterface::class);
        $authCodeRepository->method('getNewAuthCode')->willReturnCallback(static fn (): AuthCodeEntity => new AuthCodeEntity());
        $authCodeRepository->method('revokeAuthCode')->willReturnCallback(
            function (string $id): void {
                $this->revoked[] = $id;
            }
        );
        $authCodeRepository->method('isAuthCodeRevoked')->willReturnCallback(
            fn (string $id): bool => in_array($id, $this->revoked, true)
        );

        $user = new UserEntity();
        $user->setIdentifier('user');
        $userRepository = $this->createMock(UserRepositoryInterface::class);
        $userRepository->method('getUserEntityByUserCredentials')->willReturn($user);

        $deviceCodeRepository = $this->createMock(DeviceCodeRepositoryInterface::class);
        $deviceCodeRepository->method('getDeviceCodeEntityByDeviceCode')->willReturnCallback(
            fn (): ?DeviceCodeEntity => $this->deviceCode
        );
        $deviceCodeRepository->method('revokeDeviceCode')->willReturnCallback(
            function (string $id): void {
                $this->revoked[] = $id;
            }
        );

        $server = new AuthorizationServer(
            $clientRepository,
            $accessTokenRepository,
            $scopeRepository,
            'file://' . __DIR__ . '/../Stubs/private.key',
            str_repeat('a', 32),
            $this->responseType
        );

        foreach (
            [
                new AuthCodeGrant($authCodeRepository, $refreshTokenRepository, new DateInterval('PT10M')),
                new ClientCredentialsGrant(),
                new DeviceCodeGrant($deviceCodeRepository, $refreshTokenRepository, new DateInterval('PT10M'), 'https://a'),
                new ImplicitGrant(new DateInterval('PT10M')),
                new PasswordGrant($userRepository, $refreshTokenRepository),
                new RefreshTokenGrant($refreshTokenRepository),
            ] as $grant
        ) {
            $server->enableGrantType($grant);
        }

        // After the grants, because the order must not matter
        if ($proofValidator !== null) {
            $server->enableDPoP($proofValidator, $required);
        }

        return $server;
    }

    private function createProofValidator(?FixedDPoPNonceRepository $nonceRepository = null): DPoPProofValidator
    {
        return new DPoPProofValidator(
            $this->proofRepository,
            'https://auth.example.com',
            nonceRepository: $nonceRepository
        );
    }

    /**
     * @param array<string, mixed> $parameters
     */
    private function createTokenRequest(array $parameters, ?string $proof = null): ServerRequestInterface
    {
        $request = (new ServerRequest([], [], 'http://10.0.0.1/token', 'POST'))->withParsedBody(
            [...['client_id' => 'client', 'client_secret' => 'secret'], ...$parameters]
        );

        return $proof === null ? $request : $request->withHeader('DPoP', $proof);
    }

    private function createProof(?DPoPKey $key = null): string
    {
        return ($key ?? $this->key)->createProof('POST', self::TOKEN_URI);
    }

    /**
     * @param array<string, mixed> $parameters
     *
     * @return array<string, mixed>
     */
    private function requestToken(AuthorizationServer $server, array $parameters, ?string $proof = null): array
    {
        $response = $server->respondToAccessTokenRequest($this->createTokenRequest($parameters, $proof), new Response());

        return json_decode((string) $response->getBody(), true);
    }

    /**
     * @param array<string, mixed> $parameters
     */
    private function assertTokenRequestFails(
        AuthorizationServer $server,
        array $parameters,
        ?string $proof,
        string $errorType,
        string $hint
    ): void {
        $before = [$this->revoked, $this->persistedAccessTokens];

        try {
            $this->requestToken($server, $parameters, $proof);
            self::fail('The request was accepted');
        } catch (OAuthServerException $exception) {
            self::assertSame($errorType, $exception->getErrorType());
            self::assertSame(400, $exception->getHttpStatusCode());
            self::assertStringContainsString($hint, (string) $exception->getHint());
        }

        self::assertSame($before, [$this->revoked, $this->persistedAccessTokens], 'The request had side effects');
    }

    /**
     * @param array<string, mixed> $response
     */
    private function assertBound(array $response, DPoPKey $key): void
    {
        self::assertSame('DPoP', $response['token_type']);
        self::assertSame(['jkt' => $key->getThumbprint()], self::getConfirmation($response));
    }

    /**
     * @param array<string, mixed> $response
     */
    private static function assertNotBound(array $response): void
    {
        self::assertSame('Bearer', $response['token_type']);
        self::assertNull(self::getConfirmation($response));
    }

    /**
     * @param array<string, mixed> $response
     */
    private static function getConfirmation(array $response): mixed
    {
        $token = (new Parser(new JoseEncoder()))->parse($response['access_token']);
        self::assertInstanceOf(UnencryptedToken::class, $token);

        return $token->claims()->get('cnf');
    }

    /**
     * @param array<string, mixed> $parameters
     */
    private function validateAuthorizationRequest(AuthorizationServer $server, array $parameters = []): AuthorizationRequestInterface
    {
        return $server->validateAuthorizationRequest(new ServerRequest([], [], null, null, 'php://input', [], [], [
            'response_type' => 'code',
            'client_id' => 'client',
            'redirect_uri' => self::REDIRECT_URI,
            'state' => 'xyz',
            'code_challenge' => str_repeat('a', 43),
            ...$parameters,
        ]));
    }

    /**
     * @return array<string, mixed> The parameters of the token request
     */
    private function authorize(AuthorizationServer $server, mixed $dpopJkt = null): array
    {
        $authorizationRequest = $this->validateAuthorizationRequest($server, $dpopJkt === null ? [] : ['dpop_jkt' => $dpopJkt]);
        $user = new UserEntity();
        $user->setIdentifier('user');
        $authorizationRequest->setUser($user);
        $authorizationRequest->setAuthorizationApproved(true);

        $response = $server->completeAuthorizationRequest($authorizationRequest, new Response());
        parse_str((string) parse_url($response->getHeaderLine('Location'), PHP_URL_QUERY), $query);

        return [
            'grant_type' => 'authorization_code',
            'code' => $query['code'] ?? null,
            'redirect_uri' => self::REDIRECT_URI,
            'code_verifier' => str_repeat('a', 43),
        ];
    }

    private function approveDevice(): void
    {
        $this->deviceCode = new DeviceCodeEntity();
        $this->deviceCode->setIdentifier('device');
        $this->deviceCode->setClient($this->client);
        $this->deviceCode->setExpiryDateTime((new DateTimeImmutable())->add(new DateInterval('PT10M')));
        $this->deviceCode->setUserIdentifier('user');
        $this->deviceCode->setUserApproved(true);
    }

    /**
     * @return array<string, mixed>
     */
    private function prepareGrant(AuthorizationServer $server, string $grant): array
    {
        switch ($grant) {
            case 'authorization_code':
                return $this->authorize($server);
            case 'device_code':
                $this->approveDevice();

                return ['grant_type' => 'urn:ietf:params:oauth:grant-type:device_code', 'device_code' => 'device'];
            case 'password':
                return ['grant_type' => 'password', 'username' => 'a', 'password' => 'b'];
            case 'refresh_token':
                // A token from before DPoP was used
                $response = $this->requestToken($server, ['grant_type' => 'password', 'username' => 'a', 'password' => 'b']);
                $this->persistedAccessTokens = [];

                return ['grant_type' => 'refresh_token', 'refresh_token' => $response['refresh_token']];
            default:
                $this->client = $this->createClient(new ClientEntity(), true);

                return ['grant_type' => 'client_credentials', 'scope' => 'read'];
        }
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function grantProvider(): iterable
    {
        foreach (['authorization_code', 'client_credentials', 'device_code', 'password', 'refresh_token'] as $grant) {
            yield $grant => [$grant];
        }
    }

    #[DataProvider('grantProvider')]
    public function testBindsAccessTokensOfEveryGrant(string $grant): void
    {
        $server = $this->createServer($this->createProofValidator());
        $response = $this->requestToken($server, $this->prepareGrant($server, $grant), $this->createProof());

        $this->assertBound($response, $this->key);

        // The application can store the thumbprint, for example for introspection
        self::assertCount(1, $this->persistedAccessTokens);
        self::assertInstanceOf(DPoPAccessTokenEntity::class, $this->persistedAccessTokens[0]);
        self::assertSame($this->key->getThumbprint(), $this->persistedAccessTokens[0]->getDPoPKeyThumbprint());
    }

    #[DataProvider('grantProvider')]
    public function testIssuesBearerTokensWithoutProof(string $grant): void
    {
        $server = $this->createServer($this->createProofValidator());

        self::assertNotBound($this->requestToken($server, $this->prepareGrant($server, $grant)));
    }

    #[DataProvider('grantProvider')]
    public function testIgnoresTheProofIfDPoPIsNotEnabled(string $grant): void
    {
        $server = $this->createServer(null);
        $response = $this->requestToken($server, $this->prepareGrant($server, $grant), 'not even a proof');

        self::assertNull($server->getDPoPProofValidator());
        self::assertNotBound($response);
    }

    public function testKeyDoesNotLeakIntoTheNextRequest(): void
    {
        $server = $this->createServer($this->createProofValidator());
        $parameters = $this->prepareGrant($server, 'client_credentials');

        $this->assertBound($this->requestToken($server, $parameters, $this->createProof()), $this->key);
        self::assertNotBound($this->requestToken($server, $parameters));

        $otherKey = new DPoPKey();
        $this->assertBound($this->requestToken($server, $parameters, $this->createProof($otherKey)), $otherKey);
    }

    #[DataProvider('grantProvider')]
    public function testFailedProofHasNoSideEffects(string $grant): void
    {
        $server = $this->createServer($this->createProofValidator());
        $parameters = $this->prepareGrant($server, $grant);
        $usedProof = $this->createProof();
        $this->assertBound(
            $this->requestToken($server, ['grant_type' => 'password', 'username' => 'a', 'password' => 'b'], $usedProof),
            $this->key
        );

        foreach (['', 'a', $usedProof, $this->key->createProof('POST', 'https://auth.example.com/other')] as $proof) {
            $this->assertTokenRequestFails($server, $parameters, $proof, 'invalid_dpop_proof', 'DPoP');
        }

        // The code or refresh token can still be used
        $this->assertBound($this->requestToken($server, $parameters, $this->createProof()), $this->key);
    }

    #[DataProvider('grantProvider')]
    public function testRequiredForAllClients(string $grant): void
    {
        $parameters = $this->prepareGrant($this->createServer($this->createProofValidator()), $grant);
        $server = $this->createServer($this->createProofValidator(), true);

        $this->assertTokenRequestFails($server, $parameters, null, 'invalid_dpop_proof', 'required');
        $this->assertBound($this->requestToken($server, $parameters, $this->createProof()), $this->key);
    }

    #[DataProvider('grantProvider')]
    public function testRequiredForOneClient(string $grant): void
    {
        $server = $this->createServer($this->createProofValidator());
        $parameters = $this->prepareGrant($server, $grant);
        $this->client = $this->createClient(new DPoPClientEntity(), $this->client->isConfidential());

        if ($this->deviceCode !== null) {
            $this->deviceCode->setClient($this->client);
        }

        $this->assertTokenRequestFails($server, $parameters, null, 'invalid_dpop_proof', 'required');
        $this->assertBound($this->requestToken($server, $parameters, $this->createProof()), $this->key);
    }

    public function testClientThatRequiresDPoPGetsNoTokenIfDPoPIsNotEnabled(): void
    {
        $server = $this->createServer(null);
        $this->client = $this->createClient(new DPoPClientEntity(), true);

        $this->assertTokenRequestFails(
            $server,
            ['grant_type' => 'client_credentials'],
            $this->createProof(),
            'invalid_dpop_proof',
            'required'
        );
    }

    public function testImplicitGrant(): void
    {
        $parameters = ['response_type' => 'token'];
        $request = $this->validateAuthorizationRequest($this->createServer($this->createProofValidator()), $parameters);
        self::assertSame('implicit', $request->getGrantTypeId());

        $user = new UserEntity();
        $user->setIdentifier('user');
        $request->setUser($user);
        $request->setAuthorizationApproved(true);
        $server = $this->createServer($this->createProofValidator(), true);

        // Validated before DPoP was required
        try {
            $server->completeAuthorizationRequest($request, new Response());
            self::fail('An unbound token was issued');
        } catch (OAuthServerException $exception) {
            self::assertSame('invalid_dpop_proof', $exception->getErrorType());
        }

        self::assertSame([], $this->persistedAccessTokens);

        $this->expectException(OAuthServerException::class);
        $this->expectExceptionCode(14);
        $this->validateAuthorizationRequest($server, $parameters);
    }

    #[DataProvider('grantProvider')]
    public function testUnsupportedEntityIsDetectedBeforeAnythingIsUsedUp(string $grant): void
    {
        $server = $this->createServer($this->createProofValidator());
        $parameters = $this->prepareGrant($server, $grant);
        $this->entitySupportsDPoP = false;

        try {
            $this->requestToken($server, $parameters, $this->createProof());
            self::fail('The token was issued');
        } catch (LogicException $exception) {
            self::assertStringContainsString('DPoPBoundTokenInterface', $exception->getMessage());
        }

        self::assertSame([], $this->revoked);
        self::assertSame([], $this->persistedAccessTokens);

        // Nothing changes for clients that do not use DPoP
        self::assertNotBound($this->requestToken($server, $parameters));
    }

    public function testUnsupportedResponseType(): void
    {
        $this->responseType = new StubResponseType();
        $server = $this->createServer($this->createProofValidator());

        $this->expectException(LogicException::class);
        $this->expectExceptionMessage('DPoPResponseTypeInterface');
        $this->requestToken($server, ['grant_type' => 'password', 'username' => 'a', 'password' => 'b'], $this->createProof());
    }

    public function testUnsupportedGrantType(): void
    {
        $grant = $this->createMock(GrantTypeInterface::class);
        $grant->method('getIdentifier')->willReturn('custom');
        $grant->method('canRespondToAccessTokenRequest')->willReturnCallback(
            static fn (ServerRequestInterface $request): bool => ((array) $request->getParsedBody())['grant_type'] === 'custom'
        );
        $grant->expects(self::never())->method('respondToAccessTokenRequest');
        $server = $this->createServer($this->createProofValidator());
        $server->enableGrantType($grant);

        $this->expectException(LogicException::class);
        $this->expectExceptionMessage('DPoPGrantTypeInterface');
        $this->requestToken($server, ['grant_type' => 'custom'], $this->createProof());
    }

    public function testGrantThatDoesNotBindTheToken(): void
    {
        $grant = new class () extends AbstractGrant {
            public function getIdentifier(): string
            {
                return 'custom';
            }

            public function respondToAccessTokenRequest(
                ServerRequestInterface $request,
                ResponseTypeInterface $responseType,
                DateInterval $accessTokenTTL
            ): ResponseTypeInterface {
                $token = new DPoPAccessTokenEntity();
                $token->setExpiryDateTime(new DateTimeImmutable());
                $responseType->setAccessToken($token);

                return $responseType;
            }
        };
        $server = $this->createServer($this->createProofValidator());
        $server->enableGrantType($grant);

        $this->expectException(LogicException::class);
        $this->expectExceptionMessage('did not bind');
        $this->requestToken($server, ['grant_type' => 'custom'], $this->createProof());
    }

    public function testRefreshTokenOfPublicClientIsBound(): void
    {
        $server = $this->createServer($this->createProofValidator());
        $response = $this->requestToken($server, $this->authorize($server), $this->createProof());
        $this->assertBound($response, $this->key);
        $parameters = ['grant_type' => 'refresh_token', 'refresh_token' => $response['refresh_token']];

        $this->assertTokenRequestFails($server, $parameters, null, 'invalid_grant', 'another DPoP key');
        $this->assertTokenRequestFails($server, $parameters, $this->createProof(new DPoPKey()), 'invalid_grant', 'another DPoP key');

        // Also if DPoP has been disabled in the meantime
        $this->assertTokenRequestFails($this->createServer(null), $parameters, $this->createProof(), 'invalid_grant', 'another DPoP key');

        $response = $this->requestToken($server, $parameters, $this->createProof());
        $this->assertBound($response, $this->key);

        // The new refresh token is bound too
        $parameters['refresh_token'] = $response['refresh_token'];
        $this->assertTokenRequestFails($server, $parameters, $this->createProof(new DPoPKey()), 'invalid_grant', 'another DPoP key');
        $this->assertBound($this->requestToken($server, $parameters, $this->createProof()), $this->key);
    }

    public function testRefreshTokenOfConfidentialClientIsNotBound(): void
    {
        $this->client = $this->createClient(new ClientEntity(), true);
        $server = $this->createServer($this->createProofValidator());
        $response = $this->requestToken($server, $this->authorize($server), $this->createProof());
        $this->assertBound($response, $this->key);

        $newKey = new DPoPKey();
        $response = $this->requestToken(
            $server,
            ['grant_type' => 'refresh_token', 'refresh_token' => $response['refresh_token']],
            $this->createProof($newKey)
        );
        $this->assertBound($response, $newKey);
    }

    public function testAuthorizationCodeIsBound(): void
    {
        $server = $this->createServer($this->createProofValidator());
        $parameters = $this->authorize($server, $this->key->getThumbprint());

        $this->assertTokenRequestFails($server, $parameters, null, 'invalid_grant', 'another DPoP key');
        $this->assertTokenRequestFails($server, $parameters, $this->createProof(new DPoPKey()), 'invalid_grant', 'another DPoP key');
        $this->assertTokenRequestFails($this->createServer(null), $parameters, $this->createProof(), 'invalid_grant', 'another DPoP key');
        $this->assertBound($this->requestToken($server, $parameters, $this->createProof()), $this->key);
    }

    public function testThumbprintParameterIsIgnoredIfDPoPIsNotEnabled(): void
    {
        $server = $this->createServer(null);

        foreach ([$this->key->getThumbprint(), 'invalid', ['a']] as $value) {
            self::assertNotBound($this->requestToken($server, $this->authorize($server, $value)));
        }
    }

    public function testEmptyThumbprintParameterIsTreatedAsOmitted(): void
    {
        $server = $this->createServer($this->createProofValidator());

        self::assertNotBound($this->requestToken($server, $this->authorize($server, '')));
    }

    public function testInvalidThumbprintParameter(): void
    {
        $server = $this->createServer($this->createProofValidator());
        $thumbprint = $this->key->getThumbprint();

        foreach (['a', $thumbprint . '=', $thumbprint . "\n", ' ' . $thumbprint, [$thumbprint], str_repeat('a', 10000)] as $value) {
            try {
                $this->authorize($server, $value);
                self::fail('The parameter was accepted');
            } catch (OAuthServerException $exception) {
                self::assertSame('invalid_request', $exception->getErrorType());
                self::assertSame('Check the `dpop_jkt` parameter', $exception->getHint());
                self::assertSame(self::REDIRECT_URI . '?state=xyz', $exception->getRedirectUri());
            }
        }
    }

    public function testUnsupportedAuthorizationRequest(): void
    {
        $server = $this->createServer($this->createProofValidator());
        $server->enableGrantType(new class (
            $this->createMock(AuthCodeRepositoryInterface::class),
            $this->createMock(RefreshTokenRepositoryInterface::class),
            new DateInterval('PT10M'),
            $this->createMock(AuthorizationRequestInterface::class)
        ) extends AuthCodeGrant {
            public function __construct(
                AuthCodeRepositoryInterface $authCodeRepository,
                RefreshTokenRepositoryInterface $refreshTokenRepository,
                DateInterval $authCodeTTL,
                private AuthorizationRequestInterface $authorizationRequest
            ) {
                parent::__construct($authCodeRepository, $refreshTokenRepository, $authCodeTTL);
            }

            protected function createAuthorizationRequest(): AuthorizationRequestInterface
            {
                return $this->authorizationRequest;
            }
        });

        $this->validateAuthorizationRequest($server);

        $this->expectException(LogicException::class);
        $this->expectExceptionMessage('DPoPAuthorizationRequestInterface');
        $this->validateAuthorizationRequest($server, ['dpop_jkt' => $this->key->getThumbprint()]);
    }

    public function testNonce(): void
    {
        $server = $this->createServer($this->createProofValidator(new FixedDPoPNonceRepository()));
        $middleware = new AuthorizationServerMiddleware($server);
        $request = function (?string $nonce) use ($middleware): Response {
            $response = $middleware(
                $this->createTokenRequest(
                    ['grant_type' => 'password', 'username' => 'a', 'password' => 'b'],
                    $this->key->createProof('POST', self::TOKEN_URI, ['nonce' => $nonce])
                ),
                new Response(),
                static fn (ServerRequestInterface $request, Response $response): Response => $response
            );
            self::assertInstanceOf(Response::class, $response);

            return $response;
        };

        $response = $request(null);
        self::assertSame(400, $response->getStatusCode());
        self::assertSame(['nonce-2'], $response->getHeader('DPoP-Nonce'));
        self::assertSame('use_dpop_nonce', json_decode((string) $response->getBody(), true)['error']);

        // An older nonce is still accepted, and the client is told to use the new one
        $response = $request('nonce-1');
        self::assertSame(200, $response->getStatusCode());
        self::assertSame(['nonce-2'], $response->getHeader('DPoP-Nonce'));

        $response = $request('nonce-2');
        self::assertSame(200, $response->getStatusCode());
        self::assertFalse($response->hasHeader('DPoP-Nonce'));
    }

    private static function createUser(): UserEntity
    {
        $user = new UserEntity();
        $user->setIdentifier('user');

        return $user;
    }

    #[DataProvider('grantProvider')]
    public function testProofIsNotUsedUpBeforeTheRequestTurnsOutToBeValid(string $grant): void
    {
        $server = $this->createServer($this->createProofValidator());
        $parameters = $this->prepareGrant($server, $grant);
        $this->client = $this->createClient(new ClientEntity(), true);

        if ($this->deviceCode !== null) {
            $this->deviceCode->setClient($this->client);
        }

        $proof = $this->createProof();
        $this->clientAuthenticates = false;

        // Anyone could fill the storage otherwise
        try {
            $this->requestToken($server, $parameters, $proof);
            self::fail('The client was not authenticated');
        } catch (OAuthServerException $exception) {
            self::assertSame('invalid_client', $exception->getErrorType());
        }

        self::assertSame([], $this->proofRepository->proofs);

        $this->clientAuthenticates = true;
        $this->assertBound($this->requestToken($server, $parameters, $proof), $this->key);
        self::assertCount(1, $this->proofRepository->proofs);

        // The proof has been used up by now, and this is noticed before anything happens
        $parameters = $this->prepareGrant($server, $grant);
        $this->persistedAccessTokens = $this->revoked = [];
        $this->assertTokenRequestFails($server, $parameters, $proof, 'invalid_dpop_proof', 'used before');
    }

    /**
     * For grants that issue their tokens in their own way.
     */
    private function createCustomToken(ClientEntityInterface $client): DPoPAccessTokenEntity
    {
        $token = new DPoPAccessTokenEntity();
        $token->setIdentifier('custom');
        $token->setClient($client);
        $token->setExpiryDateTime(new DateTimeImmutable('+1 hour'));
        $token->setPrivateKey(new CryptKey('file://' . __DIR__ . '/../Stubs/private.key', null, false));

        return $token;
    }

    public function testProofIsUsedUpIfTheGrantDoesNotDoIt(): void
    {
        $token = $this->createCustomToken($this->client);
        $grant = new class ($token) extends AbstractGrant {
            public function __construct(private DPoPAccessTokenEntity $token)
            {
            }

            public function getIdentifier(): string
            {
                return 'custom';
            }

            public function withDPoP(bool $required, ?string $keyThumbprint = null, ?Closure $claimProof = null): static
            {
                if ($keyThumbprint !== null) {
                    $this->token->setDPoPKeyThumbprint($keyThumbprint);
                }

                return $this;
            }

            public function respondToAccessTokenRequest(
                ServerRequestInterface $request,
                ResponseTypeInterface $responseType,
                DateInterval $accessTokenTTL
            ): ResponseTypeInterface {
                $responseType->setAccessToken($this->token);

                return $responseType;
            }
        };
        $server = $this->createServer($this->createProofValidator());
        $server->enableGrantType($grant);
        $proof = $this->createProof();

        $this->assertBound($this->requestToken($server, ['grant_type' => 'custom'], $proof), $this->key);
        self::assertCount(1, $this->proofRepository->proofs);
        $this->assertTokenRequestFails($server, ['grant_type' => 'custom'], $proof, 'invalid_dpop_proof', 'used before');
    }

    public function testRequiredForOneClientIfIssueAccessTokenIsOverridden(): void
    {
        $server = $this->createServer($this->createProofValidator());
        $this->client = $this->createClient(new DPoPClientEntity(), true);
        $this->approveDevice();
        $userRepository = $this->createMock(UserRepositoryInterface::class);
        $userRepository->method('getUserEntityByUserCredentials')->willReturn(self::createUser());
        $deviceCodeRepository = $this->createMock(DeviceCodeRepositoryInterface::class);
        $deviceCodeRepository->method('getDeviceCodeEntityByDeviceCode')->willReturn($this->deviceCode);
        $authCodeRepository = $this->createMock(AuthCodeRepositoryInterface::class);
        $refreshTokenRepository = $this->createMock(RefreshTokenRepositoryInterface::class);
        $ttl = new DateInterval('PT10M');
        $parameters = [...$this->authorize($server), 'username' => 'a', 'password' => 'b', 'device_code' => 'device'];

        $grants = [
            new class ($authCodeRepository, $refreshTokenRepository, $ttl) extends AuthCodeGrant {
                use OverriddenIssueAccessTokenTrait;
            },
            new class () extends ClientCredentialsGrant {
                use OverriddenIssueAccessTokenTrait;
            },
            new class ($deviceCodeRepository, $refreshTokenRepository, $ttl, 'https://a') extends DeviceCodeGrant {
                use OverriddenIssueAccessTokenTrait;
            },
            new class ($userRepository, $refreshTokenRepository) extends PasswordGrant {
                use OverriddenIssueAccessTokenTrait;
            },
        ];

        foreach ($grants as $grant) {
            $server->enableGrantType($grant);
            $parameters['grant_type'] = $grant->getIdentifier();
            $this->assertTokenRequestFails($server, $parameters, null, 'invalid_dpop_proof', 'required');
        }
    }

    /**
     * A grant that knows nothing about DPoP.
     */
    private function createUnawareGrant(?AuthorizationRequestInterface $authorizationRequest = null): GrantTypeInterface
    {
        $grant = $this->createMock(GrantTypeInterface::class);
        $grant->method('getIdentifier')->willReturn('custom');
        $grant->method('canRespondToAuthorizationRequest')->willReturnCallback(
            static fn (ServerRequestInterface $request): bool => $request->getQueryParams()['response_type'] === 'custom'
        );
        $grant->method('validateAuthorizationRequest')->willReturn($authorizationRequest ?? new AuthorizationRequest());
        $grant->method('canRespondToAccessTokenRequest')->willReturnCallback(
            static fn (ServerRequestInterface $request): bool => ((array) $request->getParsedBody())['grant_type'] === 'custom'
        );
        $grant->method('respondToAccessTokenRequest')->willReturnCallback(
            function (ServerRequestInterface $request, ResponseTypeInterface $responseType): ResponseTypeInterface {
                $responseType->setAccessToken($this->createCustomToken($this->client));

                return $responseType;
            }
        );

        return $grant;
    }

    /**
     * @param callable(): mixed $action
     */
    private static function assertLogicException(string $message, callable $action): void
    {
        try {
            $action();
        } catch (LogicException $exception) {
            self::assertStringContainsString($message, $exception->getMessage());

            return;
        }

        self::fail('There was no exception');
    }

    public function testUnawareGrantCannotBypassTheRequirement(): void
    {
        $authorizationRequest = new AuthorizationRequest();
        $authorizationRequest->setGrantTypeId('custom');
        $grant = $this->createUnawareGrant($authorizationRequest);
        $parameters = ['response_type' => 'custom'];

        $server = $this->createServer($this->createProofValidator());
        $server->enableGrantType($grant);

        // Nothing is required, and the grant did not set a client
        $this->validateAuthorizationRequest($server, $parameters);
        $server->completeAuthorizationRequest($authorizationRequest, new Response());
        $authorizationRequest->setClient($this->client);
        $this->validateAuthorizationRequest($server, $parameters);
        self::assertNotBound($this->requestToken($server, ['grant_type' => 'custom']));

        // One client has to use DPoP, whether the server supports it or not
        $this->client = $this->createClient(new DPoPClientEntity(), false);
        $authorizationRequest->setClient($this->client);
        $disabled = $this->createServer(null);
        $disabled->enableGrantType($grant);

        foreach ([$server, $disabled] as $each) {
            self::assertLogicException('DPoPGrantTypeInterface', fn () => $this->validateAuthorizationRequest($each, $parameters));
            self::assertLogicException(
                'DPoPGrantTypeInterface',
                static fn () => $each->completeAuthorizationRequest($authorizationRequest, new Response())
            );
            $this->assertTokenRequestFails($each, ['grant_type' => 'custom'], null, 'invalid_dpop_proof', 'required');
        }

        // All clients have to
        $this->client = $this->createClient(new ClientEntity(), false);
        $authorizationRequest->setClient($this->client);
        $server = $this->createServer($this->createProofValidator(), true);
        $server->enableGrantType($grant);

        self::assertLogicException('DPoPGrantTypeInterface', fn () => $this->validateAuthorizationRequest($server, $parameters));
        self::assertLogicException(
            'DPoPGrantTypeInterface',
            static fn () => $server->completeAuthorizationRequest($authorizationRequest, new Response())
        );
        $this->assertTokenRequestFails($server, ['grant_type' => 'custom'], null, 'invalid_dpop_proof', 'required');
    }

    public function testThumbprintParameterIsNotIgnoredByGrants(): void
    {
        $server = $this->createServer($this->createProofValidator());
        $server->enableGrantType($this->createUnawareGrant());

        self::assertLogicException('dpop_jkt', fn () => $this->validateAuthorizationRequest(
            $server,
            ['response_type' => 'custom', 'dpop_jkt' => $this->key->getThumbprint()]
        ));
        $this->validateAuthorizationRequest($server, ['response_type' => 'custom', 'dpop_jkt' => '']);

        $server = $this->createServer(null);
        $server->enableGrantType($this->createUnawareGrant());
        $this->validateAuthorizationRequest($server, ['response_type' => 'custom', 'dpop_jkt' => 'a']);
    }

    public function testImplicitGrantRefusesTheThumbprintParameter(): void
    {
        $server = $this->createServer($this->createProofValidator());

        foreach ([$this->key->getThumbprint(), 'a', ['a']] as $value) {
            try {
                $this->validateAuthorizationRequest($server, ['response_type' => 'token', 'dpop_jkt' => $value]);
                self::fail('The client would get a Bearer token');
            } catch (OAuthServerException $exception) {
                self::assertSame('invalid_request', $exception->getErrorType());
                self::assertStringContainsString('DPoP', (string) $exception->getHint());
                self::assertSame(self::REDIRECT_URI . '#state=xyz', $exception->getRedirectUri());
            }
        }

        $this->validateAuthorizationRequest($server, ['response_type' => 'token', 'dpop_jkt' => '']);
        $request = $this->validateAuthorizationRequest($this->createServer(null), ['response_type' => 'token', 'dpop_jkt' => 'a']);

        // A subclass may have let the parameter pass
        self::assertInstanceOf(AuthorizationRequest::class, $request);
        $request->setDPoPKeyThumbprint('0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I');
        $request->setUser(self::createUser());
        $request->setAuthorizationApproved(true);

        self::assertLogicException(
            'without a proof',
            static fn () => $server->completeAuthorizationRequest($request, new Response())
        );
        self::assertSame([], $this->persistedAccessTokens);
    }

    /**
     * A grant that builds its own authorization code, like those that add a nonce for OpenID Connect.
     */
    private function createCustomCodeGrant(bool $withBinding): AuthCodeGrant
    {
        $authCodeRepository = $this->createMock(AuthCodeRepositoryInterface::class);
        $authCodeRepository->method('getNewAuthCode')->willReturn(new AuthCodeEntity());
        $refreshTokenRepository = $this->createMock(RefreshTokenRepositoryInterface::class);

        return new class ($authCodeRepository, $refreshTokenRepository, $withBinding) extends AuthCodeGrant {
            public function __construct(
                AuthCodeRepositoryInterface $authCodeRepository,
                RefreshTokenRepositoryInterface $refreshTokenRepository,
                private bool $withBinding
            ) {
                parent::__construct($authCodeRepository, $refreshTokenRepository, new DateInterval('PT10M'));
            }

            public function completeAuthorizationRequest(AuthorizationRequestInterface $authorizationRequest): ResponseTypeInterface
            {
                $code = $this->issueAuthCode(
                    new DateInterval('PT10M'),
                    $authorizationRequest->getClient(),
                    'user',
                    $authorizationRequest->getRedirectUri()
                );
                $payload = [
                    'auth_code_id' => $code->getIdentifier(),
                    'nonce' => 'nonce',
                    ...($this->withBinding ? $this->getAuthCodeBinding($authorizationRequest) : []),
                ];
                $response = new RedirectResponse();
                $response->setRedirectUri($this->makeRedirectUri(
                    (string) $authorizationRequest->getRedirectUri(),
                    ['code' => $this->encrypt(json_encode($payload, JSON_THROW_ON_ERROR))]
                ));

                return $response;
            }

            public function respondToAccessTokenRequest(
                ServerRequestInterface $request,
                ResponseTypeInterface $responseType,
                DateInterval $accessTokenTTL
            ): ResponseTypeInterface {
                $client = $this->validateClient($request);
                $this->decrypt((string) $this->getRequestParameter('code', $request));
                $responseType->setAccessToken($this->issueAccessToken($accessTokenTTL, $client, 'user'));

                return $responseType;
            }
        };
    }

    public function testCustomCodeCannotLoseItsBinding(): void
    {
        $server = $this->createServer($this->createProofValidator());
        $server->enableGrantType($this->createCustomCodeGrant(false));

        self::assertLogicException('getAuthCodeBinding()', fn () => $this->authorize($server, $this->key->getThumbprint()));

        // There is nothing to lose
        self::assertNotBound($this->requestToken($server, $this->authorize($server)));
    }

    public function testBindingOfTheCodeIsCheckedEvenIfTheGrantDoesNotDoIt(): void
    {
        $server = $this->createServer($this->createProofValidator());
        $server->enableGrantType($this->createCustomCodeGrant(true));
        $parameters = $this->authorize($server, $this->key->getThumbprint());

        $this->assertTokenRequestFails($server, $parameters, null, 'invalid_grant', 'another DPoP key');
        $this->assertTokenRequestFails($server, $parameters, $this->createProof(new DPoPKey()), 'invalid_grant', 'another DPoP key');
        self::assertSame([], $this->proofRepository->proofs);
        $this->assertBound($this->requestToken($server, $parameters, $this->createProof()), $this->key);
    }

    private function createCustomResponse(bool $withTokenType, bool $withBinding): BearerTokenResponse
    {
        return new class ($withTokenType, $withBinding) extends BearerTokenResponse {
            public function __construct(private bool $withTokenType, private bool $withBinding)
            {
            }

            public function generateHttpResponse(ResponseInterface $response): ResponseInterface
            {
                $response->getBody()->write(json_encode([
                    'token_type' => $this->withTokenType ? $this->getTokenType() : 'Bearer',
                    'access_token' => $this->accessToken->toString(),
                    'refresh_token' => $this->encrypt(json_encode([
                        'refresh_token_id' => 'a',
                        ...($this->withBinding ? $this->getRefreshTokenBinding() : []),
                    ], JSON_THROW_ON_ERROR)),
                ], JSON_THROW_ON_ERROR));

                return $response;
            }
        };
    }

    public function testCustomResponseCannotLoseTheBinding(): void
    {
        $parameters = ['grant_type' => 'password', 'username' => 'a', 'password' => 'b'];

        foreach (
            [
                [false, true, '`token_type`'],
                [true, false, 'getRefreshTokenBinding()'],
                [true, true, null],
            ] as [$withTokenType, $withBinding, $message]
        ) {
            $this->responseType = $this->createCustomResponse($withTokenType, $withBinding);
            $server = $this->createServer($this->createProofValidator());

            self::assertNotBound($this->requestToken($server, $parameters));

            if ($message === null) {
                $this->assertBound($this->requestToken($server, $parameters, $this->createProof()), $this->key);
            } else {
                self::assertLogicException($message, fn () => $this->requestToken($server, $parameters, $this->createProof()));
            }
        }
    }

    public function testResponseThatCannotBeReadIsNotRefused(): void
    {
        $body = $this->createMock(StreamInterface::class);
        $body->method('isReadable')->willReturn(false);
        $body->expects(self::never())->method('__toString');
        $response = $this->createServer($this->createProofValidator())->respondToAccessTokenRequest(
            $this->createTokenRequest(['grant_type' => 'password', 'username' => 'a', 'password' => 'b'], $this->createProof()),
            new Response($body)
        );

        self::assertSame(200, $response->getStatusCode());
    }

    public function testSubclassOfAuthorizationRequestMayHavePropertyOfTheSameName(): void
    {
        $authorizationRequest = new class () extends AuthorizationRequest {
            public int $dpopKeyThumbprint = 1;
        };
        $authorizationRequest->setDPoPKeyThumbprint('thumbprint');

        self::assertSame(1, $authorizationRequest->dpopKeyThumbprint);
        self::assertSame('thumbprint', $authorizationRequest->getDPoPKeyThumbprint());
    }
}
