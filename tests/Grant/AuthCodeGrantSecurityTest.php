<?php

declare(strict_types=1);

namespace LeagueTests\Grant;

use Closure;
use DateInterval;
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
use League\OAuth2\Server\RequestTypes\AuthorizationRequestInterface;
use League\OAuth2\Server\ResponseTypes\RedirectResponse;
use LeagueTests\Stubs\AccessTokenEntity;
use LeagueTests\Stubs\ClientEntity;
use LeagueTests\Stubs\CryptTraitStub;
use LeagueTests\Stubs\InMemoryAuthCodeRepository;
use LeagueTests\Stubs\InMemoryRefreshTokenRepository;
use LeagueTests\Stubs\ScopeEntity;
use LeagueTests\Stubs\StubResponseType;
use LeagueTests\Stubs\UserEntity;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

use function array_diff_key;
use function array_flip;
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
     * @var AccessTokenEntityInterface[]
     */
    private array $accessTokens = [];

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
        $grant = $this->createGrant();
        $grant->requireCodeChallengeForAllClients();

        $this->assertInvalidGrant(
            'Authorization code was issued without a code challenge',
            fn () => $this->redeem($grant, $this->createTokenRequest([], ['code_verifier' => null]))
        );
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
        $grant = $this->createGrant();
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
        $scopeRepository->method('finalizeScopes')->willReturnArgument(0);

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
