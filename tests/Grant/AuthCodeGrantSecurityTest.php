<?php

declare(strict_types=1);

namespace LeagueTests\Grant;

use Closure;
use DateInterval;
use InvalidArgumentException;
use Laminas\Diactoros\Response;
use Laminas\Diactoros\ServerRequest;
use League\OAuth2\Server\CryptKey;
use League\OAuth2\Server\Entities\AccessTokenEntityInterface;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\Grant\AuthCodeGrant;
use League\OAuth2\Server\Repositories\AccessTokenRepositoryInterface;
use League\OAuth2\Server\Repositories\AuthCodeRepositoryInterface;
use League\OAuth2\Server\Repositories\ClientRepositoryInterface;
use League\OAuth2\Server\Repositories\ScopeRepositoryInterface;
use League\OAuth2\Server\RequestAuthCodeReusedEvent;
use League\OAuth2\Server\RequestEvent;
use League\OAuth2\Server\RequestTypes\AuthorizationRequestInterface;
use League\OAuth2\Server\ResponseTypes\RedirectResponse;
use LeagueTests\Stubs\AccessTokenEntity;
use LeagueTests\Stubs\ClaimingAuthCodeRepository;
use LeagueTests\Stubs\ClientEntity;
use LeagueTests\Stubs\CryptTraitStub;
use LeagueTests\Stubs\InMemoryAuthCodeRepository;
use LeagueTests\Stubs\InMemoryRefreshTokenRepository;
use LeagueTests\Stubs\ScopeEntity;
use LeagueTests\Stubs\StubResponseType;
use LeagueTests\Stubs\UserEntity;
use LogicException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use RuntimeException;
use Throwable;

use function array_diff_key;
use function array_flip;
use function count;
use function json_encode;
use function parse_str;
use function parse_url;
use function time;

/**
 * Covers the measures from RFC 9700 (OAuth 2.0 Security Best Current Practice) for the authorization code grant.
 */
class AuthCodeGrantSecurityTest extends TestCase
{
    private const REDIRECT_URI = 'https://foo/bar';

    private const CODE_VERIFIER = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';

    private const CODE_CHALLENGE = 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM';

    private CryptTraitStub $cryptStub;

    private ClientEntity $client;

    /**
     * Called whenever scopes are finalized, which is after the revoked check and before the code is claimed.
     */
    private ?Closure $onFinalizeScopes = null;

    /**
     * @var AccessTokenEntityInterface[]
     */
    private array $accessTokens = [];

    /**
     * @var RequestAuthCodeReusedEvent[]
     */
    private array $reusedEvents = [];

    public function setUp(): void
    {
        $this->cryptStub = new CryptTraitStub();

        $this->client = new ClientEntity();
        $this->client->setIdentifier('foo');
        $this->client->setRedirectUri(self::REDIRECT_URI);
        $this->client->setConfidential();
    }

    public function testCodeChallengeMethods(): void
    {
        $grant = $this->createGrant();

        self::assertSame(['S256', 'plain'], $grant->getCodeChallengeMethods());

        $grant->disablePlainCodeChallengeMethod();

        self::assertSame(['S256'], $grant->getCodeChallengeMethods());
    }

    public function testConfidentialClientNeedsNoCodeChallengeByDefault(): void
    {
        $authorizationRequest = $this->createGrant()->validateAuthorizationRequest($this->createAuthorizationRequest());

        self::assertNull($authorizationRequest->getCodeChallenge());
    }

    public function testRequireCodeChallengeForConfidentialClient(): void
    {
        $grant = $this->createGrant();
        $grant->requireCodeChallengeForAllClients();

        $this->assertInvalidRequest(
            'Code challenge must be provided',
            fn () => $grant->validateAuthorizationRequest($this->createAuthorizationRequest())
        );
    }

    public function testRequireCodeChallengeForAllClientsWinsOverPublicClientException(): void
    {
        $this->client = new ClientEntity();
        $this->client->setRedirectUri(self::REDIRECT_URI);

        $grant = $this->createGrant();
        $grant->requireCodeChallengeForAllClients();
        $grant->disableRequireCodeChallengeForPublicClients();

        $this->assertInvalidRequest(
            'Code challenge must be provided',
            fn () => $grant->validateAuthorizationRequest($this->createAuthorizationRequest())
        );
    }

    public function testCodeWithoutCodeChallengeIsNotRedeemableWhenRequired(): void
    {
        $repository = new ClaimingAuthCodeRepository();
        $grant = $this->createGrant($repository);
        $grant->requireCodeChallengeForAllClients();

        $this->assertInvalidGrant(
            'Authorization code was issued without a code challenge',
            fn () => $this->redeem($grant, $this->createTokenRequest([], ['code_verifier' => null]))
        );
        self::assertSame([], $repository->claims);
    }

    public function testPlainIsAcceptedByDefault(): void
    {
        $authorizationRequest = $this->createGrant()->validateAuthorizationRequest(
            $this->createAuthorizationRequest(['code_challenge' => self::CODE_CHALLENGE])
        );

        self::assertSame('plain', $authorizationRequest->getCodeChallengeMethod());
    }

    /**
     * @param array<string, string> $parameters
     */
    #[DataProvider('plainParametersProvider')]
    public function testAuthorizationRequestWithPlainIsRejectedWhenDisabled(array $parameters): void
    {
        $grant = $this->createGrant();
        $grant->disablePlainCodeChallengeMethod();

        $this->assertInvalidRequest(
            'Code challenge method must be one of `S256`',
            fn () => $grant->validateAuthorizationRequest($this->createAuthorizationRequest(
                ['code_challenge' => self::CODE_CHALLENGE] + $parameters
            ))
        );
    }

    /**
     * @return array<string, array{array<string, string>}>
     */
    public static function plainParametersProvider(): array
    {
        return [
            'explicit' => [['code_challenge_method' => 'plain']],
            'omitted'  => [[]],
            'empty'    => [['code_challenge_method' => '']],
        ];
    }

    public function testStrictPolicyAcceptsS256(): void
    {
        $grant = $this->createGrant(new ClaimingAuthCodeRepository());
        $grant->requireCodeChallengeForAllClients();
        $grant->disablePlainCodeChallengeMethod();

        $authorizationRequest = $grant->validateAuthorizationRequest($this->createAuthorizationRequest([
            'code_challenge'        => self::CODE_CHALLENGE,
            'code_challenge_method' => 'S256',
        ]));

        $this->redeem($grant, $this->createTokenRequest([], ['code' => $this->approve($grant, $authorizationRequest)]));

        self::assertCount(1, $this->accessTokens);
    }

    public function testCodeWithPlainChallengeIsNotRedeemableOnceDisabled(): void
    {
        $grant = $this->createGrant();

        $code = $this->approve($grant, $grant->validateAuthorizationRequest(
            $this->createAuthorizationRequest(['code_challenge' => self::CODE_VERIFIER])
        ));

        $grant->disablePlainCodeChallengeMethod();

        $this->assertInvalidGrant(
            'The `plain` code challenge method is not accepted',
            fn () => $this->redeem($grant, $this->createTokenRequest([], ['code' => $code]))
        );
    }

    /**
     * @param array<string, mixed> $payload
     * @param string[]             $without
     */
    #[DataProvider('missingCodeChallengeMethodProvider')]
    public function testCodeChallengeWithoutMethodFailsClosed(array $payload, array $without): void
    {
        $grant = $this->createGrant();

        $this->assertInvalidGrant(
            'Authorization code has no code challenge method',
            fn () => $this->redeem($grant, $this->createTokenRequest($payload, [], $without))
        );
    }

    /**
     * @return array<string, array{array<string, mixed>, string[]}>
     */
    public static function missingCodeChallengeMethodProvider(): array
    {
        $challenge = ['code_challenge' => self::CODE_CHALLENGE];

        return [
            'absent' => [$challenge, ['code_challenge_method']],
            'null'   => [$challenge + ['code_challenge_method' => null], []],
        ];
    }

    public function testClaimedCodeIsRedeemedOnce(): void
    {
        $repository = new ClaimingAuthCodeRepository();
        $grant = $this->createGrant($repository);

        $this->redeem($grant, $this->createTokenRequest(self::pkcePayload()));

        self::assertSame(['code-id'], $repository->claims);
        self::assertTrue($repository->isAuthCodeRevoked('code-id'));
        self::assertCount(1, $this->accessTokens);
        self::assertSame([], $this->reusedEvents);
    }

    public function testConcurrentRedemptionsPersistOneToken(): void
    {
        $repository = new ClaimingAuthCodeRepository();
        $refreshTokenRepository = new InMemoryRefreshTokenRepository();
        $grant = $this->createGrant($repository, $refreshTokenRepository);

        $this->assertInvalidGrant(
            'Authorization code has been revoked',
            fn () => $this->redeemConcurrently($grant, $this->createTokenRequest(self::pkcePayload()))
        );

        self::assertSame(['code-id', 'code-id'], $repository->claims);
        self::assertCount(1, $this->accessTokens);
        self::assertCount(1, $refreshTokenRepository->persisted);
        self::assertCount(1, $this->reusedEvents);
        self::assertSame('code-id', $this->reusedEvents[0]->getAuthCodeId());
    }

    /**
     * Shows that the interleaving above is the one that matters: without the optional interface both requests succeed.
     */
    public function testConcurrentRedemptionsWithoutClaimAreUnchanged(): void
    {
        $grant = $this->createGrant(new InMemoryAuthCodeRepository());

        $this->redeemConcurrently($grant, $this->createTokenRequest(self::pkcePayload()));

        self::assertCount(2, $this->accessTokens);
        self::assertSame([], $this->reusedEvents);
    }

    /**
     * @param array<string, mixed>       $payload
     * @param array<string, string|null> $parameters
     */
    #[DataProvider('invalidRequestProvider')]
    public function testInvalidRequestDoesNotClaimCode(array $payload, array $parameters): void
    {
        $repository = new ClaimingAuthCodeRepository();
        $grant = $this->createGrant($repository);

        $this->assertRejected(fn () => $this->redeem($grant, $this->createTokenRequest($payload, $parameters)));

        self::assertSame([], $repository->claims);
        self::assertSame([], $repository->revoked);
        self::assertSame([], $this->accessTokens);
        self::assertSame([], $this->reusedEvents);
    }

    /**
     * @param array<string, mixed>       $payload
     * @param array<string, string|null> $parameters
     */
    #[DataProvider('invalidRequestProvider')]
    public function testInvalidRequestDoesNotReportReuse(array $payload, array $parameters): void
    {
        $repository = new InMemoryAuthCodeRepository();
        $repository->revoked[] = 'code-id';
        $grant = $this->createGrant($repository);

        $this->assertRejected(fn () => $this->redeem($grant, $this->createTokenRequest($payload, $parameters)));

        self::assertSame([], $this->reusedEvents);
    }

    /**
     * @return array<string, array{array<string, mixed>, array<string, string|null>}>
     */
    public static function invalidRequestProvider(): array
    {
        $pkce = self::pkcePayload();

        return [
            'other client'            => [['client_id' => 'bar'] + $pkce, []],
            'missing redirect URI'    => [$pkce, ['redirect_uri' => null]],
            'other redirect URI'      => [$pkce, ['redirect_uri' => 'https://foo/other']],
            'unexpected redirect URI' => [['redirect_uri' => null] + $pkce, []],
            'missing code verifier'   => [$pkce, ['code_verifier' => null]],
            'malformed code verifier' => [$pkce, ['code_verifier' => 'short']],
            'wrong code verifier'     => [$pkce, ['code_verifier' => self::CODE_CHALLENGE]],
            'PKCE downgrade'          => [[], []],
            'expired'                 => [['expire_time' => time() - 1] + $pkce, []],
        ];
    }

    public function testInvalidClientCredentialsDoNotClaimCodeOrReportReuse(): void
    {
        $repository = new ClaimingAuthCodeRepository();
        $repository->revoked[] = 'code-id';
        $grant = $this->createGrant($repository);

        $this->assertRejected(fn () => $this->redeem(
            $grant,
            $this->createTokenRequest(self::pkcePayload(), ['client_secret' => 'wrong'])
        ));

        self::assertSame([], $repository->claims);
        self::assertSame([], $this->reusedEvents);
    }

    public function testInvalidScopeDoesNotClaimCode(): void
    {
        $repository = new ClaimingAuthCodeRepository();
        $grant = $this->createGrant($repository);

        $this->assertRejected(fn () => $this->redeem(
            $grant,
            $this->createTokenRequest(['scopes' => ['unknown']] + self::pkcePayload())
        ));

        self::assertSame([], $repository->claims);
    }

    public function testReplayReportsIdentifiers(): void
    {
        $repository = new InMemoryAuthCodeRepository();
        $grant = $this->createGrant($repository);
        $request = $this->createTokenRequest(self::pkcePayload());

        $this->redeem($grant, $request);
        $this->assertInvalidGrant(
            'Authorization code has been revoked',
            fn () => $this->redeem($grant, $request)
        );

        self::assertCount(1, $this->accessTokens);
        self::assertCount(1, $this->reusedEvents);

        $event = $this->reusedEvents[0];
        self::assertSame(RequestEvent::AUTH_CODE_REUSED, $event->eventName());
        self::assertSame($request, $event->getRequest());
        self::assertSame('code-id', $event->getAuthCodeId());
        self::assertSame('foo', $event->getClientId());
        self::assertSame('123', $event->getUserId());
    }

    /**
     * The application has to learn that the tokens could not be revoked, whatever its listener throws.
     *
     * @param class-string<LogicException> $exceptionClass
     */
    #[DataProvider('listenerExceptionProvider')]
    public function testExceptionOfReuseListenerIsNotReportedAsClientError(string $exceptionClass): void
    {
        $repository = new InMemoryAuthCodeRepository();
        $repository->revoked[] = 'code-id';
        $grant = $this->createGrant($repository);
        $exception = new $exceptionClass('Could not revoke the tokens');
        $grant->getListenerRegistry()->subscribeTo(
            RequestEvent::AUTH_CODE_REUSED,
            static fn () => throw $exception
        );

        try {
            $this->redeem($grant, $this->createTokenRequest(self::pkcePayload()));
        } catch (Throwable $caught) {
        }

        self::assertSame($exception, $caught ?? null);
    }

    /**
     * @return array<array{class-string<LogicException>}>
     */
    public static function listenerExceptionProvider(): array
    {
        return [[LogicException::class], [InvalidArgumentException::class]];
    }

    public function testReplayWithoutPkceOrRedirectUriIsReported(): void
    {
        $repository = new InMemoryAuthCodeRepository();
        $repository->revoked[] = 'code-id';
        $grant = $this->createGrant($repository);

        $this->assertRejected(fn () => $this->redeem($grant, $this->createTokenRequest(
            ['redirect_uri' => null],
            ['redirect_uri' => null, 'code_verifier' => null]
        )));

        self::assertCount(1, $this->reusedEvents);
    }

    private function createGrant(
        ?AuthCodeRepositoryInterface $authCodeRepository = null,
        InMemoryRefreshTokenRepository $refreshTokenRepository = new InMemoryRefreshTokenRepository()
    ): AuthCodeGrant {
        $clientRepository = self::createStub(ClientRepositoryInterface::class);
        $clientRepository->method('getClientEntity')->willReturnCallback(fn () => $this->client);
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

        $grant = new AuthCodeGrant(
            $authCodeRepository ?? new InMemoryAuthCodeRepository(),
            $refreshTokenRepository,
            new DateInterval('PT10M')
        );
        $grant->setClientRepository($clientRepository);
        $grant->setScopeRepository($scopeRepository);
        $grant->setAccessTokenRepository($accessTokenRepository);
        $grant->setDefaultScope('basic');
        $grant->setEncryptionKey($this->cryptStub->getKey());
        $grant->setPrivateKey(new CryptKey('file://' . __DIR__ . '/../Stubs/private.key'));
        $grant->getListenerRegistry()->subscribeTo(
            RequestEvent::AUTH_CODE_REUSED,
            function (object $event): void {
                self::assertInstanceOf(RequestAuthCodeReusedEvent::class, $event);
                $this->reusedEvents[] = $event;
            }
        );

        return $grant;
    }

    /**
     * @param array<string, string> $parameters
     */
    private function createAuthorizationRequest(array $parameters = []): ServerRequest
    {
        return (new ServerRequest())->withQueryParams([
            'response_type' => 'code',
            'client_id'     => 'foo',
            'redirect_uri'  => self::REDIRECT_URI,
        ] + $parameters);
    }

    /**
     * Approve the authorization request and return the issued code.
     */
    private function approve(AuthCodeGrant $grant, AuthorizationRequestInterface $authorizationRequest): string
    {
        $user = new UserEntity();
        $user->setIdentifier('123');

        $authorizationRequest->setUser($user);
        $authorizationRequest->setAuthorizationApproved(true);

        $response = $grant->completeAuthorizationRequest($authorizationRequest);
        self::assertInstanceOf(RedirectResponse::class, $response);

        $location = $response->generateHttpResponse(new Response())->getHeaderLine('Location');
        parse_str((string) parse_url($location, PHP_URL_QUERY), $query);
        self::assertIsString($query['code']);

        return $query['code'];
    }

    /**
     * @return array<string, string>
     */
    private static function pkcePayload(): array
    {
        return [
            'code_challenge'        => self::CODE_CHALLENGE,
            'code_challenge_method' => 'S256',
        ];
    }

    /**
     * @param array<string, mixed>       $payload    Overrides for the decrypted code
     * @param array<string, string|null> $parameters Overrides for the request, null removes a parameter
     * @param string[]                   $without    Properties to leave out of the decrypted code
     */
    private function createTokenRequest(array $payload = [], array $parameters = [], array $without = []): ServerRequest
    {
        $payload += [
            'client_id'             => 'foo',
            'redirect_uri'          => self::REDIRECT_URI,
            'auth_code_id'          => 'code-id',
            'scopes'                => ['basic'],
            'user_id'               => '123',
            'expire_time'           => time() + 600,
            'code_challenge'        => null,
            'code_challenge_method' => null,
        ];

        return (new ServerRequest())->withParsedBody($parameters + [
            'grant_type'    => 'authorization_code',
            'client_id'     => 'foo',
            'client_secret' => 'bar',
            'redirect_uri'  => self::REDIRECT_URI,
            'code_verifier' => self::CODE_VERIFIER,
            'code'          => $this->cryptStub->doEncrypt(
                json_encode(array_diff_key($payload, array_flip($without)), JSON_THROW_ON_ERROR)
            ),
        ]);
    }

    private function redeem(AuthCodeGrant $grant, ServerRequest $request): void
    {
        $grant->respondToAccessTokenRequest($request, new StubResponseType(), new DateInterval('PT5M'));
    }

    /**
     * Redeem the same code twice, where the second request runs after the first one passed the revoked check, but before
     * the first one issues its tokens.
     */
    private function redeemConcurrently(AuthCodeGrant $grant, ServerRequest $request): void
    {
        $this->onFinalizeScopes = function () use ($grant, $request): void {
            $this->onFinalizeScopes = null;
            $this->redeem($grant, $request);

            if (count($this->accessTokens) !== 1) {
                throw new RuntimeException('The second request should have been successful');
            }
        };

        $this->redeem($grant, $request);
    }

    private function assertInvalidRequest(string $hint, Closure $callback): void
    {
        $exception = $this->assertRejected($callback);
        self::assertSame('invalid_request', $exception->getErrorType());
        self::assertSame($hint, $exception->getHint());
    }

    private function assertInvalidGrant(string $hint, Closure $callback): void
    {
        $exception = $this->assertRejected($callback);
        self::assertSame('invalid_grant', $exception->getErrorType());
        self::assertSame(400, $exception->getHttpStatusCode());
        self::assertSame($hint, $exception->getHint());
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
