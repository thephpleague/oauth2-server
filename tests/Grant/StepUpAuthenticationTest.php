<?php

declare(strict_types=1);

namespace LeagueTests\Grant;

use Closure;
use DateInterval;
use DateTimeImmutable;
use Defuse\Crypto\Crypto;
use Defuse\Crypto\Key;
use Fiber;
use Laminas\Diactoros\Response;
use Laminas\Diactoros\ServerRequest;
use League\OAuth2\Server\AuthenticationContext;
use League\OAuth2\Server\AuthenticationRequirements;
use League\OAuth2\Server\AuthorizationServer;
use League\OAuth2\Server\Entities\AccessTokenEntityInterface;
use League\OAuth2\Server\Entities\AuthenticationContextAwareInterface;
use League\OAuth2\Server\Entities\ClientEntityInterface;
use League\OAuth2\Server\Entities\ScopeEntityInterface;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\Grant\AuthCodeGrant;
use League\OAuth2\Server\Grant\ImplicitGrant;
use League\OAuth2\Server\Grant\RefreshTokenGrant;
use League\OAuth2\Server\Repositories\AccessTokenRepositoryInterface;
use League\OAuth2\Server\Repositories\AuthCodeRepositoryInterface;
use League\OAuth2\Server\Repositories\ClientRepositoryInterface;
use League\OAuth2\Server\Repositories\RefreshTokenRepositoryInterface;
use League\OAuth2\Server\Repositories\ScopeRepositoryInterface;
use League\OAuth2\Server\RequestTypes\AuthorizationRequest;
use League\OAuth2\Server\RequestTypes\AuthorizationRequestInterface;
use League\OAuth2\Server\ResourceServer;
use League\OAuth2\Server\ResponseTypes\BearerTokenResponse;
use League\OAuth2\Server\ResponseTypes\RedirectResponse;
use League\OAuth2\Server\ResponseTypes\ResponseTypeInterface;
use LeagueTests\Stubs\AccessTokenEntity;
use LeagueTests\Stubs\AuthCodeEntity;
use LeagueTests\Stubs\AuthenticatedAccessTokenEntity;
use LeagueTests\Stubs\ClientEntity;
use LeagueTests\Stubs\RefreshTokenEntity;
use LeagueTests\Stubs\UserEntity;
use LogicException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;

use function array_filter;
use function array_map;
use function array_reverse;
use function json_decode;
use function json_encode;
use function parse_str;
use function parse_url;
use function serialize;
use function str_repeat;
use function time;
use function unserialize;

use const JSON_THROW_ON_ERROR;
use const PHP_URL_FRAGMENT;
use const PHP_URL_QUERY;

class StepUpAuthenticationTest extends TestCase
{
    private const REDIRECT_URI = 'https://client.example.com/callback';

    private Key $encryptionKey;

    private AuthCodeRepositoryInterface&MockObject $authCodeRepository;

    private RefreshTokenRepositoryInterface&MockObject $refreshTokenRepository;

    private AccessTokenRepositoryInterface&MockObject $accessTokenRepository;

    private bool $entityIsAware = true;

    private ?ResponseTypeInterface $responseType = null;

    /**
     * Whether the repository waits for I/O, so that another request can run in the meantime
     */
    private bool $repositoryWaits = false;

    /**
     * A context that the repository sets on new tokens itself
     */
    private ?AuthenticationContext $contextOfTheRepository = null;

    /**
     * @var string[]|string
     */
    private array|string $redirectUris = self::REDIRECT_URI;

    /**
     * @var list<string|null> The user identifiers that new tokens were requested for
     */
    private array $userIdentifiers = [];

    /**
     * @var list<AccessTokenEntityInterface>
     */
    private array $persistedTokens = [];

    protected function setUp(): void
    {
        $this->encryptionKey = Key::createNewRandomKey();

        $this->authCodeRepository = $this->createMock(AuthCodeRepositoryInterface::class);
        $this->authCodeRepository->method('getNewAuthCode')->willReturnCallback(static fn () => new AuthCodeEntity());

        $this->refreshTokenRepository = $this->createMock(RefreshTokenRepositoryInterface::class);
        $this->refreshTokenRepository->method('getNewRefreshToken')
            ->willReturnCallback(static fn () => new RefreshTokenEntity());

        $this->accessTokenRepository = $this->createMock(AccessTokenRepositoryInterface::class);
        $this->accessTokenRepository->method('getNewToken')->willReturnCallback(
            function (ClientEntityInterface $client, array $scopes, ?string $userIdentifier): AccessTokenEntity {
                $this->userIdentifiers[] = $userIdentifier;

                if ($this->repositoryWaits) {
                    Fiber::suspend();
                }

                $token = $this->entityIsAware ? new AuthenticatedAccessTokenEntity() : new AccessTokenEntity();
                $token->setClient($client);

                if ($token instanceof AuthenticatedAccessTokenEntity) {
                    $token->setAuthenticationContext($this->contextOfTheRepository);
                }

                if ($userIdentifier !== null && $userIdentifier !== '') {
                    $token->setUserIdentifier($userIdentifier);
                }

                return $token;
            }
        );
        $this->accessTokenRepository->method('persistNewAccessToken')->willReturnCallback(
            function (AccessTokenEntityInterface $token): void {
                $this->persistedTokens[] = clone $token;
            }
        );
    }

    private function authCodeGrant(): AuthCodeGrant
    {
        return new AuthCodeGrant($this->authCodeRepository, $this->refreshTokenRepository, new DateInterval('PT10M'));
    }

    private function server(bool $enabled = true, ?AuthCodeGrant $authCodeGrant = null): AuthorizationServer
    {
        $client = new ClientEntity();
        $client->setIdentifier('client');
        $client->setRedirectUri($this->redirectUris);
        $client->setConfidential();

        $clientRepository = $this->createMock(ClientRepositoryInterface::class);
        $clientRepository->method('getClientEntity')->willReturn($client);
        $clientRepository->method('validateClient')->willReturn(true);

        $scopeRepository = $this->createMock(ScopeRepositoryInterface::class);
        $scopeRepository->method('finalizeScopes')->willReturnArgument(0);

        $server = new AuthorizationServer(
            $clientRepository,
            $this->accessTokenRepository,
            $scopeRepository,
            'file://' . __DIR__ . '/../Stubs/private.key',
            $this->encryptionKey,
            $this->responseType
        );

        $authCodeGrant ??= $this->authCodeGrant();
        $implicitGrant = new ImplicitGrant(new DateInterval('PT10M'));

        if ($enabled) {
            $authCodeGrant->enableStepUpAuthentication();
            $implicitGrant->enableStepUpAuthentication();
        }

        $server->enableGrantType($authCodeGrant);
        $server->enableGrantType($implicitGrant);
        $server->enableGrantType(new RefreshTokenGrant($this->refreshTokenRepository));

        return $server;
    }

    /**
     * @param array<string, mixed> $parameters
     */
    private function authorize(AuthorizationServer $server, array $parameters): AuthorizationRequest
    {
        $request = $server->validateAuthorizationRequest((new ServerRequest())->withQueryParams($parameters + [
            'response_type' => 'code',
            'client_id' => 'client',
            'state' => 'xyz',
        ]));

        self::assertInstanceOf(AuthorizationRequest::class, $request);

        return $request;
    }

    private function approve(AuthorizationRequest $request, ?string $acr, ?int $authTime): void
    {
        $request->setUser(new UserEntity());
        $request->setAuthorizationApproved(true);
        $request->setAuthenticationContext(
            new AuthenticationContext($acr, $authTime === null ? null : new DateTimeImmutable('@' . $authTime))
        );
    }

    /**
     * @return array<array-key, mixed>
     */
    private function complete(AuthorizationServer $server, AuthorizationRequestInterface $request): array
    {
        $location = $server->completeAuthorizationRequest($request, new Response())->getHeaderLine('Location');
        parse_str((string) (parse_url($location, PHP_URL_FRAGMENT) ?? parse_url($location, PHP_URL_QUERY)), $parameters);

        return $parameters;
    }

    /**
     * @param array<string, mixed> $parameters
     *
     * @return array<string, mixed>
     */
    private function requestToken(AuthorizationServer $server, array $parameters): array
    {
        $request = (new ServerRequest())
            ->withParsedBody($parameters + ['client_id' => 'client', 'client_secret' => 'secret']);

        return json_decode(
            (string) $server->respondToAccessTokenRequest($request, new Response())->getBody(),
            true,
            flags: JSON_THROW_ON_ERROR
        );
    }

    private function useToken(string $accessToken): ServerRequestInterface
    {
        $server = new ResourceServer($this->accessTokenRepository, 'file://' . __DIR__ . '/../Stubs/public.key');

        return $server->validateAuthenticatedRequest(
            (new ServerRequest())->withHeader('Authorization', 'Bearer ' . $accessToken)
        );
    }

    /**
     * @return array<string, mixed>
     */
    private function decrypt(string $payload): array
    {
        return json_decode(Crypto::decrypt($payload, $this->encryptionKey), true, flags: JSON_THROW_ON_ERROR);
    }

    /**
     * @param array<string, mixed> $payload
     */
    private function encrypt(array $payload): string
    {
        return Crypto::encrypt(json_encode($payload, JSON_THROW_ON_ERROR), $this->encryptionKey);
    }

    public function testFullFlow(): void
    {
        $server = $this->server();
        $authTime = time() - 1000;

        $request = $this->authorize($server, ['acr_values' => 'hw mfa', 'max_age' => '3600']);
        self::assertSame(['hw', 'mfa'], $request->getAuthenticationRequirements()?->getAcrValues());
        self::assertSame(3600, $request->getAuthenticationRequirements()->getMaxAge());

        // Applications keep the request in the session while the user logs in
        $request = unserialize(serialize($request));
        self::assertInstanceOf(AuthorizationRequest::class, $request);

        $this->approve($request, 'mfa', $authTime);
        $token = $this->requestToken($server, [
            'grant_type' => 'authorization_code',
            'code' => $this->complete($server, $request)['code'],
        ]);

        // The original authentication, no matter how often the token is refreshed
        for ($i = 0; $i < 3; ++$i) {
            $apiRequest = $this->useToken($token['access_token']);
            self::assertSame('mfa', $apiRequest->getAttribute('oauth_acr'));
            self::assertSame($authTime, $apiRequest->getAttribute('oauth_auth_time'));

            // An entity that stores its values instead of using a JWT needs them now
            $persisted = $this->persistedTokens[$i];
            self::assertInstanceOf(AuthenticationContextAwareInterface::class, $persisted);
            self::assertSame(
                ['acr' => 'mfa', 'auth_time' => $authTime],
                $persisted->getAuthenticationContext()?->toClaims()
            );

            $token = $this->requestToken($server, [
                'grant_type' => 'refresh_token',
                'refresh_token' => $token['refresh_token'],
            ]);
        }
    }

    public function testImplicitGrant(): void
    {
        $server = $this->server();
        $authTime = time() - 10;

        $request = $this->authorize($server, ['response_type' => 'token', 'acr_values' => 'mfa', 'max_age' => '60']);
        $this->approve($request, 'mfa', $authTime);

        $apiRequest = $this->useToken($this->complete($server, $request)['access_token']);
        self::assertSame('mfa', $apiRequest->getAttribute('oauth_acr'));
        self::assertSame($authTime, $apiRequest->getAttribute('oauth_auth_time'));
    }

    public function testImplicitGrantUnmet(): void
    {
        $server = $this->server();
        $request = $this->authorize($server, ['response_type' => 'token', 'max_age' => '60']);
        $this->approve($request, null, time() - 100);

        try {
            $this->complete($server, $request);
            self::fail('The user authenticated too long ago');
        } catch (OAuthServerException $exception) {
            $location = $exception->generateHttpResponse(new Response(), true)->getHeaderLine('Location');
        }

        parse_str((string) parse_url($location, PHP_URL_FRAGMENT), $parameters);
        self::assertSame('unmet_authentication_requirements', $parameters['error'] ?? null);
        self::assertSame('xyz', $parameters['state'] ?? null);
        self::assertSame([], $this->persistedTokens);
    }

    public function testContextIsUsedEvenIfTheClientDidNotAsk(): void
    {
        $server = $this->server();
        $request = $this->authorize($server, []);
        self::assertNull($request->getAuthenticationRequirements());

        $this->approve($request, 'pwd', 1000);

        $payload = $this->decrypt($this->complete($server, $request)['code']);
        self::assertSame(['acr' => 'pwd', 'auth_time' => 1000], $payload['authentication_context']);
    }

    public function testParametersAreIgnoredIfDisabled(): void
    {
        $this->entityIsAware = false;
        $server = $this->server(enabled: false);

        foreach ([['acr_values' => 'mfa', 'max_age' => '0'], ['acr_values' => ['x'], 'max_age' => 'x']] as $parameters) {
            $request = $this->authorize($server, $parameters);
            self::assertNull($request->getAuthenticationRequirements());

            $request->setUser(new UserEntity());
            $request->setAuthorizationApproved(true);
            $code = $this->complete($server, $request)['code'];

            self::assertArrayNotHasKey('authentication_context', $this->decrypt($code));

            $token = $this->requestToken($server, ['grant_type' => 'authorization_code', 'code' => $code]);
            self::assertArrayNotHasKey('authentication_context', $this->decrypt($token['refresh_token']));
            self::assertNull($this->useToken($token['access_token'])->getAttribute('oauth_acr'));
            self::assertNull($this->useToken($token['access_token'])->getAttribute('oauth_auth_time'));
        }
    }

    public function testReportingAContextWhileDisabledIsAMistake(): void
    {
        $server = $this->server(enabled: false);
        $request = $this->authorize($server, []);
        $this->approve($request, 'mfa', time());

        $this->authCodeRepository->expects(self::never())->method('persistNewAuthCode');
        $this->expectException(LogicException::class);
        $this->expectExceptionMessage('enableStepUpAuthentication()');

        $this->complete($server, $request);
    }

    /**
     * @param array<string, mixed> $parameters
     * @param string[]|null        $acrValues  Null if there are no requirements
     */
    #[DataProvider('validParameters')]
    public function testValidParameters(array $parameters, ?array $acrValues, ?int $maxAge): void
    {
        $requirements = $this->authorize($this->server(), $parameters)->getAuthenticationRequirements();

        self::assertSame($acrValues, $requirements?->getAcrValues());
        self::assertSame($maxAge, $requirements?->getMaxAge());
    }

    /**
     * @return array<string, array{array<string, mixed>, string[]|null, int|null}>
     */
    public static function validParameters(): array
    {
        return [
            'absent' => [[], null, null],
            'without values' => [['acr_values' => '', 'max_age' => ''], null, null],
            'only spaces' => [['acr_values' => '  '], null, null],
            'zero' => [['max_age' => '0'], [], 0],
            'leading zeros' => [['max_age' => '005'], [], 5],
            'largest' => [['max_age' => '2147483647'], [], 2147483647],
            'acr called zero' => [['acr_values' => '0'], ['0'], null],
            'order and duplicates' => [['acr_values' => 'b  a b'], ['b', 'a'], null],
            'URI' => [['acr_values' => 'urn:mace:incommon:iap:silver'], ['urn:mace:incommon:iap:silver'], null],
        ];
    }

    /**
     * @param array<string, mixed> $parameters
     */
    #[DataProvider('invalidParameters')]
    public function testInvalidParameters(array $parameters, string $name): void
    {
        foreach (['code', 'token'] as $responseType) {
            try {
                $this->authorize($this->server(), $parameters + ['response_type' => $responseType]);
                self::fail('The parameter is invalid');
            } catch (OAuthServerException $exception) {
                self::assertSame('invalid_request', $exception->getErrorType());
                self::assertStringContainsString('`' . $name . '`', (string) $exception->getHint());
            }
        }
    }

    /**
     * @return array<string, array{array<string, mixed>, string}>
     */
    public static function invalidParameters(): array
    {
        return [
            'max_age list' => [['max_age' => ['5']], 'max_age'],
            'max_age negative' => [['max_age' => '-1'], 'max_age'],
            'max_age fraction' => [['max_age' => '1.5'], 'max_age'],
            'max_age exponent' => [['max_age' => '1e3'], 'max_age'],
            'max_age text' => [['max_age' => 'never'], 'max_age'],
            'max_age too large' => [['max_age' => '2147483648'], 'max_age'],
            'max_age overflow' => [['max_age' => '18446744073709551616'], 'max_age'],
            'max_age invalid, acr_values valid' => [['max_age' => 'x', 'acr_values' => 'mfa'], 'max_age'],
            'acr_values list' => [['acr_values' => ['mfa']], 'acr_values'],
            'acr_values nested list' => [['acr_values' => ['a' => ['b' => 'c']]], 'acr_values'],
            'acr_values quote' => [['acr_values' => 'mfa a"b'], 'acr_values'],
            'acr_values line break' => [['acr_values' => "mfa\r\nX-Injected: 1"], 'acr_values'],
            'acr_values tab' => [['acr_values' => "mfa\thw"], 'acr_values'],
            'acr_values null byte' => [['acr_values' => "mfa\0hw"], 'acr_values'],
            'acr_values invalid UTF-8' => [['acr_values' => "\xff"], 'acr_values'],
            'acr_values too long' => [['acr_values' => str_repeat('a ', 1024) . 'a'], 'acr_values'],
        ];
    }

    #[DataProvider('unmetContexts')]
    public function testUnmetRequirements(?string $acr, ?int $age, string $maxAge, bool $withUser): void
    {
        $server = $this->server();
        $request = $this->authorize($server, ['acr_values' => 'hw mfa', 'max_age' => $maxAge]);
        $context = new AuthenticationContext($acr, $age === null ? null : new DateTimeImmutable('@' . (time() - $age)));
        $request->setAuthenticationContext($context);

        if ($withUser) {
            $request->setUser(new UserEntity());
            $request->setAuthorizationApproved(true);
        }

        self::assertFalse($request->getAuthenticationRequirements()?->isMetBy($context));
        $this->authCodeRepository->expects(self::never())->method('persistNewAuthCode');

        try {
            $this->complete($server, $request);
            self::fail('The requirements are not met');
        } catch (OAuthServerException $exception) {
            self::assertSame(30, $exception->getCode());
            $response = $exception->generateHttpResponse(new Response());
        }

        self::assertSame(302, $response->getStatusCode());
        $location = $response->getHeaderLine('Location');
        self::assertStringStartsWith(self::REDIRECT_URI . '?', $location);
        parse_str((string) parse_url($location, PHP_URL_QUERY), $parameters);
        self::assertSame('unmet_authentication_requirements', $parameters['error'] ?? null);
        self::assertSame('xyz', $parameters['state'] ?? null);
    }

    /**
     * @return array<string, array{string|null, int|null, string, bool}>
     */
    public static function unmetContexts(): array
    {
        return [
            'lower acr' => ['pwd', 0, '60', true],
            'acr not known' => [null, 0, '60', true],
            'stale login' => ['mfa', 100, '60', true],
            'session from before the request' => ['mfa', 5, '0', true],
            'time not known' => ['mfa', null, '60', true],
            'nothing known' => [null, null, '60', true],
            'user could not authenticate' => [null, null, '60', false],
            'user stopped halfway' => ['pwd', 0, '60', false],
        ];
    }

    public function testTimeForLoginAndConsentDoesNotCount(): void
    {
        $server = $this->server();
        $request = $this->authorize($server, ['max_age' => '0']);

        // As if the request had been received five minutes ago, and the user logged in a minute later
        $request->setAuthenticationRequirements(
            new AuthenticationRequirements([], 0, new DateTimeImmutable('-5 minutes'))
        );
        $authTime = time() - 240;
        $this->approve($request, null, $authTime);

        self::assertSame($authTime, $this->decrypt($this->complete($server, $request)['code'])['authentication_context']['auth_time']);
    }

    public function testDeniedRequestNeedsNoContext(): void
    {
        $server = $this->server();
        $request = $this->authorize($server, ['acr_values' => 'mfa']);
        $request->setUser(new UserEntity());
        $request->setAuthorizationApproved(false);

        try {
            $this->complete($server, $request);
            self::fail('The user denied the request');
        } catch (OAuthServerException $exception) {
            self::assertSame('access_denied', $exception->getErrorType());
        }
    }

    public function testDeniedRequestWithContext(): void
    {
        $server = $this->server();
        $request = $this->authorize($server, ['acr_values' => 'mfa']);
        $this->approve($request, 'mfa', time());
        $request->setAuthorizationApproved(false);

        $this->expectException(OAuthServerException::class);
        $this->expectExceptionCode(9);

        $this->complete($server, $request);
    }

    public function testApprovedRequestNeedsAContext(): void
    {
        $server = $this->server();
        $request = $this->authorize($server, ['acr_values' => 'mfa']);
        $request->setUser(new UserEntity());
        $request->setAuthorizationApproved(true);

        $this->authCodeRepository->expects(self::never())->method('persistNewAuthCode');
        $this->expectException(LogicException::class);
        $this->expectExceptionMessage('setAuthenticationContext()');

        $this->complete($server, $request);
    }

    public function testAuthTimeInTheFuture(): void
    {
        $server = $this->server();
        $request = $this->authorize($server, ['max_age' => '60']);
        $this->approve($request, null, time() + 3600);

        $this->authCodeRepository->expects(self::never())->method('persistNewAuthCode');
        $this->expectException(LogicException::class);
        $this->expectExceptionMessage('in the future');

        $this->complete($server, $request);
    }

    public function testAuthTimeSlightlyAheadIsNow(): void
    {
        $server = $this->server();
        $request = $this->authorize($server, ['max_age' => '60', 'acr_values' => 'mfa']);
        $this->approve($request, 'mfa', time() + 30);

        $payload = $this->decrypt($this->complete($server, $request)['code'])['authentication_context'];
        self::assertLessThanOrEqual(time(), $payload['auth_time']);
        self::assertGreaterThan(time() - 10, $payload['auth_time']);
        self::assertSame('mfa', $payload['acr']);
    }

    public function testEntityWithoutSupportIsNoticedBeforeConsent(): void
    {
        $this->entityIsAware = false;
        $server = $this->server();

        // Nothing is needed if the client does not ask
        $this->authorize($server, []);

        $this->expectException(LogicException::class);
        $this->expectExceptionMessage(AuthenticationContextAwareInterface::class);

        $this->authorize($server, ['max_age' => '0']);
    }

    public function testEntityWithoutSupportIsNoticedBeforeACodeIsIssued(): void
    {
        $this->entityIsAware = false;
        $server = $this->server();
        $request = $this->authorize($server, []);
        $this->approve($request, 'mfa', time());

        $this->authCodeRepository->expects(self::never())->method('persistNewAuthCode');
        $this->expectException(LogicException::class);
        $this->expectExceptionMessage(AuthenticationContextAwareInterface::class);

        $this->complete($server, $request);
    }

    public function testEntityWithoutSupportIsNoticedBeforeACodeIsUsed(): void
    {
        $server = $this->server();
        $request = $this->authorize($server, ['acr_values' => 'mfa']);
        $this->approve($request, 'mfa', time());
        $code = $this->complete($server, $request)['code'];

        $this->entityIsAware = false;
        $this->authCodeRepository->expects(self::never())->method('revokeAuthCode');

        try {
            $this->requestToken($server, ['grant_type' => 'authorization_code', 'code' => $code]);
            self::fail('The entity cannot carry the context');
        } catch (LogicException $exception) {
            self::assertStringContainsString(AuthenticationContextAwareInterface::class, $exception->getMessage());
            self::assertSame([], $this->persistedTokens);
        }
    }

    public function testEntityWithoutSupportIsNoticedBeforeARefreshTokenIsUsed(): void
    {
        $this->entityIsAware = false;
        $this->refreshTokenRepository->expects(self::never())->method('revokeRefreshToken');
        $this->accessTokenRepository->expects(self::never())->method('revokeAccessToken');

        $this->expectException(LogicException::class);
        $this->expectExceptionMessage(AuthenticationContextAwareInterface::class);

        $this->requestToken($this->server(), [
            'grant_type' => 'refresh_token',
            'refresh_token' => $this->refreshToken(['authentication_context' => ['acr' => 'mfa', 'auth_time' => 1000]]),
        ]);
    }

    /**
     * @param array<string, mixed> $members
     */
    private function refreshToken(array $members): string
    {
        return $this->encrypt($members + [
            'client_id' => 'client',
            'refresh_token_id' => 'refresh',
            'access_token_id' => 'access',
            'scopes' => [],
            'user_id' => '123',
            'expire_time' => time() + 100,
        ]);
    }

    public function testRefreshTokensWithoutUsableValuesGiveNoClaims(): void
    {
        $server = $this->server();

        $payloads = [
            [],
            ['authentication_context' => ['acr' => ['mfa'], 'auth_time' => '1000']],
            ['authentication_context' => 'mfa'],
            ['authentication_context' => null],
        ];

        foreach ($payloads as $members) {
            $token = $this->requestToken($server, [
                'grant_type' => 'refresh_token',
                'refresh_token' => $this->refreshToken($members),
            ]);
            $request = $this->useToken($token['access_token']);

            self::assertNull($request->getAttribute('oauth_acr'));
            self::assertNull($request->getAttribute('oauth_auth_time'));
            self::assertArrayNotHasKey('authentication_context', $this->decrypt($token['refresh_token']));
        }
    }

    /**
     * Applications may store these names themselves, for example for ID tokens. Nobody has checked the values.
     */
    public function testValuesOfTheApplicationAreNotAContext(): void
    {
        $values = ['acr' => 'mfa', 'auth_time' => 1000];
        $code = $this->encrypt($values + [
            'client_id' => 'client',
            'redirect_uri' => null,
            'auth_code_id' => 'code',
            'scopes' => [],
            'user_id' => '123',
            'expire_time' => time() + 100,
        ]);
        $parameters = [
            ['grant_type' => 'authorization_code', 'code' => $code],
            ['grant_type' => 'refresh_token', 'refresh_token' => $this->refreshToken($values)],
        ];

        foreach ([[false, false], [false, true], [true, false], [true, true]] as [$enabled, $this->entityIsAware]) {
            foreach ($parameters as $requestParameters) {
                $request = $this->useToken(
                    $this->requestToken($this->server($enabled), $requestParameters)['access_token']
                );

                self::assertNull($request->getAttribute('oauth_acr'));
                self::assertNull($request->getAttribute('oauth_auth_time'));
            }
        }
    }

    /**
     * Run requests that take turns whenever the repository waits for I/O, however often that is.
     *
     * @param array<string, Closure(): string> $requests
     *
     * @return array<string, string>
     */
    private static function takeTurns(array $requests): array
    {
        $fibers = array_map(static fn (Closure $request): Fiber => new Fiber($request), $requests);

        foreach ($fibers as $fiber) {
            $fiber->start();
        }

        do {
            $running = array_filter($fibers, static fn (Fiber $fiber): bool => !$fiber->isTerminated());

            foreach ($running as $fiber) {
                $fiber->resume();
            }
        } while ($running !== []);

        return array_map(static fn (Fiber $fiber) => $fiber->getReturn(), $fibers);
    }

    public function testConcurrentRequests(): void
    {
        $server = $this->server();
        $refresh = fn (array $members) => $this->requestToken($server, [
            'grant_type' => 'refresh_token',
            'refresh_token' => $this->refreshToken($members),
        ])['access_token'];
        $implicit = function (?AuthenticationContext $context) use ($server): string {
            $request = $this->authorize($server, ['response_type' => 'token']);
            $request->setUser(new UserEntity());
            $request->setAuthorizationApproved(true);
            $request->setAuthenticationContext($context);

            return $this->complete($server, $request)['access_token'];
        };
        $context = ['acr' => 'mfa', 'auth_time' => 1000];

        $cases = [
            [
                'without' => static fn () => $refresh([]),
                'with' => static fn () => $refresh(['authentication_context' => $context]),
            ],
            [
                'without' => static fn () => $implicit(null),
                'with' => static fn () => $implicit(AuthenticationContext::fromClaims($context)),
            ],
        ];

        foreach ($cases as $requests) {
            foreach ([$requests, array_reverse($requests)] as $order) {
                $this->repositoryWaits = true;
                $tokens = self::takeTurns($order);
                $this->repositoryWaits = false;

                self::assertNull($this->useToken($tokens['without'])->getAttribute('oauth_acr'));
                self::assertNull($this->useToken($tokens['without'])->getAttribute('oauth_auth_time'));
                self::assertSame('mfa', $this->useToken($tokens['with'])->getAttribute('oauth_acr'));
                self::assertSame(1000, $this->useToken($tokens['with'])->getAttribute('oauth_auth_time'));
            }
        }
    }

    public function testContextOfAnotherRequestIsNoticed(): void
    {
        $server = $this->server();
        $this->contextOfTheRepository = new AuthenticationContext('mfa');

        $this->expectException(LogicException::class);
        $this->expectExceptionMessage('does not have the authentication context of this request');

        $this->requestToken($server, ['grant_type' => 'refresh_token', 'refresh_token' => $this->refreshToken([])]);
    }

    public function testContextIsOnlyKeptForOneToken(): void
    {
        $grant = new class ($this->authCodeRepository, $this->refreshTokenRepository, new DateInterval('PT10M')) extends AuthCodeGrant {
            public function issueTwice(ClientEntityInterface $client): AccessTokenEntityInterface
            {
                $issue = fn () => $this->issueAccessToken(new DateInterval('PT1H'), $client, '123');
                $this->issueWithAuthenticationContext(new AuthenticationContext('mfa'), $issue);

                return $issue();
            }
        };
        $this->server(true, $grant);
        $token = $grant->issueTwice(new ClientEntity());

        self::assertInstanceOf(AuthenticatedAccessTokenEntity::class, $token);
        self::assertNull($token->getAuthenticationContext());
    }

    public function testUnmetRequirementsAreSentToTheRequestedRedirectUri(): void
    {
        $this->redirectUris = ['https://client.example.com/other', self::REDIRECT_URI];
        $server = $this->server();
        $request = $this->authorize($server, ['acr_values' => 'mfa', 'redirect_uri' => self::REDIRECT_URI]);
        $request->setAuthenticationContext(new AuthenticationContext());

        try {
            $this->complete($server, $request);
            self::fail('The requirements are not met');
        } catch (OAuthServerException $exception) {
            self::assertStringStartsWith(self::REDIRECT_URI . '?', (string) $exception->getRedirectUri());
        }
    }

    public function testEntityIsCheckedForTheUser(): void
    {
        $server = $this->server();
        $request = $this->authorize($server, ['acr_values' => 'mfa']);
        $this->approve($request, 'mfa', time());
        $this->complete($server, $request);

        // Not known in the authorization request yet, but when it is completed
        self::assertSame([null, '123'], $this->userIdentifiers);
    }

    public function testContextDoesNotLeakIntoTheNextToken(): void
    {
        $server = $this->server();
        $this->requestToken($server, [
            'grant_type' => 'refresh_token',
            'refresh_token' => $this->refreshToken(['authentication_context' => ['acr' => 'mfa', 'auth_time' => 1000]]),
        ]);
        $token = $this->requestToken($server, [
            'grant_type' => 'refresh_token',
            'refresh_token' => $this->refreshToken([]),
        ]);

        self::assertNull($this->useToken($token['access_token'])->getAttribute('oauth_acr'));
    }

    public function testCustomAuthorizationRequestWithoutSupport(): void
    {
        $grant = new class ($this->authCodeRepository, $this->refreshTokenRepository, new DateInterval('PT10M'), $this->createMock(AuthorizationRequestInterface::class)) extends AuthCodeGrant {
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
        };
        $parameters = ['response_type' => 'code', 'client_id' => 'client'];

        // It keeps working as long as the feature is not used
        $request = (new ServerRequest())->withQueryParams($parameters);
        self::assertNotInstanceOf(
            AuthorizationRequest::class,
            $this->server(true, $grant)->validateAuthorizationRequest($request)
        );

        $this->expectException(LogicException::class);
        $this->expectExceptionMessage('AuthenticationRequirementsAwareInterface');

        $this->server(true, $grant)->validateAuthorizationRequest($request->withQueryParams($parameters + ['max_age' => '5']));
    }

    public function testOverriddenIssueAccessTokenMustKeepTheContext(): void
    {
        $grant = new class ($this->authCodeRepository, $this->refreshTokenRepository, new DateInterval('PT10M')) extends AuthCodeGrant {
            /**
             * @param ScopeEntityInterface[] $scopes
             */
            protected function issueAccessToken(
                DateInterval $accessTokenTTL,
                ClientEntityInterface $client,
                string|null $userIdentifier,
                array $scopes = []
            ): AccessTokenEntityInterface {
                $accessToken = $this->accessTokenRepository->getNewToken($client, $scopes, $userIdentifier);
                $this->accessTokenRepository->persistNewAccessToken($accessToken);

                return $accessToken;
            }
        };
        $server = $this->server(true, $grant);
        $request = $this->authorize($server, ['acr_values' => 'mfa']);
        $this->approve($request, 'mfa', time());
        $code = $this->complete($server, $request)['code'];

        // A missing interface is noticed before the override is called
        $this->entityIsAware = false;

        try {
            $this->requestToken($server, ['grant_type' => 'authorization_code', 'code' => $code]);
            self::fail('The entity cannot carry the context');
        } catch (LogicException $exception) {
            self::assertStringContainsString(AuthenticationContextAwareInterface::class, $exception->getMessage());
            self::assertSame([], $this->persistedTokens);
        }

        $this->entityIsAware = true;
        $this->expectException(LogicException::class);
        $this->expectExceptionMessage('must keep the authentication context');

        $this->requestToken($server, ['grant_type' => 'authorization_code', 'code' => $code]);
    }

    /**
     * A grant that builds its own authorization code, like those that add a nonce for OpenID Connect.
     */
    private function customCodeGrant(bool $withContext): AuthCodeGrant
    {
        return new class ($this->authCodeRepository, $this->refreshTokenRepository, $withContext) extends AuthCodeGrant {
            public function __construct(
                AuthCodeRepositoryInterface $authCodeRepository,
                RefreshTokenRepositoryInterface $refreshTokenRepository,
                private bool $withContext
            ) {
                parent::__construct($authCodeRepository, $refreshTokenRepository, new DateInterval('PT10M'));
            }

            public function completeAuthorizationRequest(AuthorizationRequestInterface $authorizationRequest): ResponseTypeInterface
            {
                // Other data is none of the business of the library
                $this->encrypt('nonce');
                $this->encrypt('{"nonce":"nonce"}');

                $context = $this->withContext ? $this->getVerifiedAuthenticationContext($authorizationRequest) : null;
                $response = new RedirectResponse();
                $response->setRedirectUri($this->makeRedirectUri('https://client.example.com/callback', [
                    'code' => $this->encrypt(json_encode([
                        'client_id' => 'client',
                        'redirect_uri' => null,
                        'auth_code_id' => 'code',
                        'scopes' => [],
                        'user_id' => '123',
                        'expire_time' => time() + 600,
                        'nonce' => 'nonce',
                        ...$context?->toPayload() ?? [],
                    ], JSON_THROW_ON_ERROR)),
                ]));

                return $response;
            }
        };
    }

    public function testCustomCodeCannotLoseTheContext(): void
    {
        $server = $this->server(true, $this->customCodeGrant(false));

        // Without a context there is nothing to lose, so older code keeps working
        self::assertArrayHasKey('code', $this->complete($server, $this->authorize($server, [])));

        $withContext = $this->authorize($server, []);
        $this->approve($withContext, null, time());
        $unmet = $this->authorize($server, ['acr_values' => 'mfa']);
        $this->approve($unmet, null, null);

        foreach ([$withContext, $unmet, $this->authorize($server, ['max_age' => '5'])] as $request) {
            try {
                $this->complete($server, $request);
                self::fail('The context was lost');
            } catch (LogicException $exception) {
                self::assertStringContainsString('getVerifiedAuthenticationContext()', $exception->getMessage());
            }
        }
    }

    public function testCustomCodeKeepsTheContext(): void
    {
        $server = $this->server(true, $this->customCodeGrant(true));
        $request = $this->authorize($server, ['acr_values' => 'mfa', 'max_age' => '60']);
        // Is changed to the current time
        $this->approve($request, 'mfa', time() + 30);

        $token = $this->requestToken($server, [
            'grant_type' => 'authorization_code',
            'code' => $this->complete($server, $request)['code'],
        ]);

        self::assertSame('mfa', $this->useToken($token['access_token'])->getAttribute('oauth_acr'));
    }

    public function testCustomImplicitGrantCannotLoseTheContext(): void
    {
        $server = $this->server();
        $grant = new class (new DateInterval('PT10M')) extends ImplicitGrant {
            public function completeAuthorizationRequest(AuthorizationRequestInterface $authorizationRequest): ResponseTypeInterface
            {
                $accessToken = $this->issueAccessToken(new DateInterval('PT10M'), $authorizationRequest->getClient(), '123');
                $response = new RedirectResponse();
                $response->setRedirectUri('https://client.example.com/callback#access_token=' . $accessToken->toString());

                return $response;
            }
        };
        $grant->enableStepUpAuthentication();
        $server->enableGrantType($grant);

        self::assertArrayHasKey('access_token', $this->complete($server, $this->authorize($server, ['response_type' => 'token'])));

        $request = $this->authorize($server, ['response_type' => 'token', 'acr_values' => 'mfa']);
        $this->approve($request, 'mfa', null);

        $this->expectException(LogicException::class);
        $this->expectExceptionMessage('getVerifiedAuthenticationContext()');

        $this->complete($server, $request);
    }

    public function testCustomResponseCannotLoseTheContext(): void
    {
        $createResponse = static fn (bool $withContext): BearerTokenResponse => new class ($withContext) extends BearerTokenResponse {
            public function __construct(private bool $withContext)
            {
            }

            public function generateHttpResponse(ResponseInterface $response): ResponseInterface
            {
                $response->getBody()->write(json_encode([
                    'refresh_token' => $this->encrypt(json_encode([
                        'refresh_token_id' => 'a',
                        ...($this->withContext ? $this->getRefreshTokenAuthenticationContext() : []),
                    ], JSON_THROW_ON_ERROR)),
                ], JSON_THROW_ON_ERROR));

                return $response;
            }
        };
        $refresh = function (bool $withContext, array $members) use ($createResponse): array {
            $this->responseType = $createResponse($withContext);

            return $this->decrypt($this->requestToken($this->server(), [
                'grant_type' => 'refresh_token',
                'refresh_token' => $this->refreshToken($members),
            ])['refresh_token']);
        };
        $context = ['authentication_context' => ['acr' => 'mfa', 'auth_time' => 1000]];

        self::assertSame(['refresh_token_id' => 'a'], $refresh(false, []));
        self::assertSame(['refresh_token_id' => 'a'] + $context, $refresh(true, $context));

        $this->expectException(LogicException::class);
        $this->expectExceptionMessage('getRefreshTokenAuthenticationContext()');

        $refresh(false, $context);
    }
}
