<?php

declare(strict_types=1);

namespace LeagueTests\Grant;

use Closure;
use DateInterval;
use DateTimeImmutable;
use Fiber;
use InvalidArgumentException;
use Laminas\Diactoros\Response;
use Laminas\Diactoros\ServerRequest;
use Laminas\Diactoros\StreamFactory;
use League\OAuth2\Server\AuthorizationServer;
use League\OAuth2\Server\AuthorizationValidators\BearerTokenValidator;
use League\OAuth2\Server\CryptKey;
use League\OAuth2\Server\Entities\AccessTokenEntityInterface;
use League\OAuth2\Server\Entities\ClientEntityInterface;
use League\OAuth2\Server\Entities\MayActTokenInterface;
use League\OAuth2\Server\Entities\ScopeEntityInterface;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\Grant\TokenExchangeGrant;
use League\OAuth2\Server\Repositories\AccessTokenRepositoryInterface;
use League\OAuth2\Server\Repositories\ClientRepositoryInterface;
use League\OAuth2\Server\Repositories\ScopeRepositoryInterface;
use League\OAuth2\Server\RequestEvent;
use League\OAuth2\Server\ResponseTypes\BearerTokenResponse;
use League\OAuth2\Server\ResponseTypes\ResponseTypeInterface;
use League\OAuth2\Server\TokenExchange\Actor;
use League\OAuth2\Server\TokenExchange\IssuedAccessTokenValidator;
use League\OAuth2\Server\TokenExchange\TokenExchangeApproval;
use League\OAuth2\Server\TokenExchange\TokenExchangedEvent;
use League\OAuth2\Server\TokenExchange\TokenExchangeRequest;
use League\OAuth2\Server\TokenExchange\TokenType;
use League\OAuth2\Server\TokenExchange\TokenValidatorInterface;
use League\OAuth2\Server\TokenExchange\ValidatedToken;
use LeagueTests\Stubs\AccessTokenEntity;
use LeagueTests\Stubs\ClientEntity;
use LeagueTests\Stubs\ExchangedAccessTokenEntity;
use LeagueTests\Stubs\ScopeEntity;
use LeagueTests\Stubs\StubResponseType;
use LeagueTests\Stubs\TokenExchangePolicy;
use LeagueTests\TokenExchange\JwtFactory;
use LogicException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ResponseInterface;
use RuntimeException;

use function array_fill;
use function array_filter;
use function array_map;
use function base64_decode;
use function chmod;
use function explode;
use function http_build_query;
use function implode;
use function in_array;
use function json_decode;
use function json_encode;
use function range;
use function str_repeat;
use function strtr;
use function time;

class TokenExchangeGrantTest extends TestCase
{
    private const GRANT_TYPE = 'urn:ietf:params:oauth:grant-type:token-exchange';

    private const API = 'https://api.example.com/v1';

    /**
     * @var list<AccessTokenEntityInterface>
     */
    private array $persisted = [];

    private TokenExchangePolicy $policy;

    /**
     * @var class-string<AccessTokenEntity>
     */
    private string $entityClass = ExchangedAccessTokenEntity::class;

    /**
     * @var list<non-empty-string>
     */
    private array $appendedScopes = [];

    /**
     * What a custom repository does with a new token
     *
     * @var (Closure(ExchangedAccessTokenEntity): void)|null
     */
    private ?Closure $changeNewToken = null;

    /**
     * @var list<array{string, string|null}> The grant types and user identifiers passed to finalizeScopes()
     */
    private array $finalizedScopesFor = [];

    public function setUp(): void
    {
        chmod(__DIR__ . '/../Stubs/public.key', 0600);
        chmod(__DIR__ . '/../Stubs/private.key', 0600);
    }

    /**
     * @param (Closure(TokenExchangeRequest): ?TokenExchangeApproval)|null $decide
     */
    private function createGrant(?Closure $decide = null): TokenExchangeGrant
    {
        $this->policy = new TokenExchangePolicy($decide ?? static fn () => TokenExchangeApproval::impersonation());

        $validator = new IssuedAccessTokenValidator(
            $this->createAccessTokenRepository(),
            'file://' . __DIR__ . '/../Stubs/public.key'
        );

        $grant = new TokenExchangeGrant($this->policy);
        $grant->enableSubjectTokenType(TokenType::ACCESS_TOKEN, $validator);
        $grant->enableActorTokenType(TokenType::ACCESS_TOKEN, $validator);

        return $grant;
    }

    private function createAccessTokenRepository(): AccessTokenRepositoryInterface
    {
        $repository = $this->createMock(AccessTokenRepositoryInterface::class);
        $repository->method('isAccessTokenRevoked')
            ->willReturnCallback(static fn (string $identifier): bool => $identifier === 'revoked');
        $repository->method('getNewToken')->willReturnCallback(
            function (ClientEntityInterface $client, array $scopes, ?string $userIdentifier): AccessTokenEntityInterface {
                $token = new $this->entityClass();
                $token->setClient($client);
                array_map($token->addScope(...), $scopes);

                if ($userIdentifier !== null && $userIdentifier !== '') {
                    $token->setUserIdentifier($userIdentifier);
                }

                if ($this->changeNewToken !== null && $token instanceof ExchangedAccessTokenEntity) {
                    ($this->changeNewToken)($token);
                }

                return $token;
            }
        );
        $repository->method('persistNewAccessToken')->willReturnCallback(
            function (AccessTokenEntityInterface $token): void {
                $this->persisted[] = $token;
            }
        );

        return $repository;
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

    private function createServer(TokenExchangeGrant $grant, ?ResponseTypeInterface $responseType = null): AuthorizationServer
    {
        $clientRepository = $this->createMock(ClientRepositoryInterface::class);
        $clientRepository->method('getClientEntity')->willReturnCallback(static function (string $identifier): ?ClientEntity {
            if (!in_array($identifier, ['gateway', 'frontend', 'public'], true)) {
                return null;
            }

            $client = new ClientEntity();
            $client->setIdentifier($identifier);

            if ($identifier !== 'public') {
                $client->setConfidential();
            }

            return $client;
        });
        $clientRepository->method('validateClient')
            ->willReturnCallback(static fn (string $identifier, ?string $secret): bool => $secret === 'secret');

        $scopeRepository = $this->createMock(ScopeRepositoryInterface::class);
        $scopeRepository->method('getScopeEntityByIdentifier')->willReturnCallback(
            static fn (string $identifier) => in_array($identifier, ['read', 'write', 'admin'], true)
                ? self::createScope($identifier)
                : null
        );
        $scopeRepository->method('finalizeScopes')->willReturnCallback(
            function (array $scopes, string $grantType, ClientEntityInterface $client, ?string $userIdentifier): array {
                $this->finalizedScopesFor[] = [$grantType, $userIdentifier];

                return [...$scopes, ...array_map(self::createScope(...), $this->appendedScopes)];
            }
        );

        $server = new AuthorizationServer(
            $clientRepository,
            $this->createAccessTokenRepository(),
            $scopeRepository,
            new CryptKey('file://' . __DIR__ . '/../Stubs/private.key'),
            'encryption-key',
            $responseType
        );
        $server->enableGrantType($grant, new DateInterval('PT5M'));

        return $server;
    }

    /**
     * @param array<string, mixed> $parameters A parameter that is set to null is left out
     */
    private static function createRequest(array $parameters = []): ServerRequest
    {
        $parameters += [
            'grant_type' => self::GRANT_TYPE,
            'client_id' => 'gateway',
            'client_secret' => 'secret',
            'subject_token' => JwtFactory::create(),
            'subject_token_type' => TokenType::ACCESS_TOKEN,
        ];

        return (new ServerRequest())
            ->withMethod('POST')
            ->withParsedBody(array_filter($parameters, static fn (mixed $value): bool => $value !== null));
    }

    /**
     * @param array<string, mixed> $parameters
     *
     * @return array<string, mixed>
     */
    private function exchange(TokenExchangeGrant $grant, array $parameters = []): array
    {
        $response = $this->createServer($grant)->respondToAccessTokenRequest(self::createRequest($parameters), new Response());

        self::assertSame('no-store', $response->getHeaderLine('Cache-Control'));

        return json_decode((string) $response->getBody(), true);
    }

    /**
     * @param array<string, mixed> $response
     *
     * @return array<string, mixed>
     */
    private static function getClaims(array $response): array
    {
        return json_decode((string) base64_decode(strtr(explode('.', $response['access_token'])[1], '-_', '+/'), true), true);
    }

    /**
     * @param array<string, mixed> $parameters
     */
    private function assertRefused(string $error, TokenExchangeGrant $grant, array $parameters = []): OAuthServerException
    {
        try {
            $this->exchange($grant, $parameters);
        } catch (OAuthServerException $exception) {
            self::assertSame($error, $exception->getErrorType());
            self::assertSame([], $this->persisted);

            return $exception;
        }

        self::fail('The request was not refused');
    }

    public function testResponse(): void
    {
        $response = $this->exchange($this->createGrant());

        self::assertSame('urn:ietf:params:oauth:token-type:access_token', $response['issued_token_type']);
        self::assertSame('Bearer', $response['token_type']);
        self::assertSame('read write', $response['scope']);
        self::assertEqualsWithDelta(300, $response['expires_in'], 2);
        self::assertArrayNotHasKey('refresh_token', $response);
        self::assertCount(1, $this->persisted);

        $claims = self::getClaims($response);

        self::assertSame('user1', $claims['sub']);
        self::assertSame('gateway', $claims['aud']);
        self::assertSame(['read', 'write'], $claims['scopes']);
        self::assertArrayNotHasKey('act', $claims);
        self::assertArrayNotHasKey('resource', $claims);
    }

    public function testPolicyGetsTheValidatedRequest(): void
    {
        $this->exchange($this->createGrant(static fn () => TokenExchangeApproval::delegation()->withResources([self::API])), [
            'actor_token' => JwtFactory::create(['sub' => 'agent', 'aud' => 'frontend', 'jti' => 'actor-jti']),
            'actor_token_type' => TokenType::ACCESS_TOKEN,
            'requested_token_type' => TokenType::ACCESS_TOKEN,
            'scope' => 'read',
            'resource' => self::API,
            'audience' => 'backend',
        ]);

        $request = $this->policy->request;

        self::assertNotNull($request);
        self::assertSame('gateway', $request->getClient()->getIdentifier());
        self::assertSame(TokenType::ACCESS_TOKEN, $request->getSubjectTokenType());
        self::assertSame('user1', $request->getSubjectToken()->getSubject());
        self::assertSame('frontend', $request->getSubjectToken()->getClientIdentifier());
        self::assertSame(TokenType::ACCESS_TOKEN, $request->getActorTokenType());
        self::assertSame('agent', $request->getActorToken()?->getSubject());
        self::assertSame(['sub' => 'agent'], $request->getActor()->getClaims());
        self::assertSame(['read'], $request->getScopes());
        self::assertSame([self::API], $request->getResources());
        self::assertSame(['backend'], $request->getAudiences());
    }

    public function testEventConnectsTheTokens(): void
    {
        $grant = $this->createGrant();
        $server = $this->createServer($grant);
        $events = [];
        $server->getListenerRegistry()->subscribeTo(
            RequestEvent::ACCESS_TOKEN_ISSUED,
            static function (object $event) use (&$events): void {
                $events[] = $event;
            }
        );

        $server->respondToAccessTokenRequest(self::createRequest(), new Response());

        self::assertCount(1, $events);
        self::assertInstanceOf(TokenExchangedEvent::class, $events[0]);
        self::assertSame('subject-jti', $events[0]->getTokenExchangeRequest()->getSubjectToken()->getIdentifier());
        self::assertSame($this->persisted[0], $events[0]->getAccessToken());
    }

    // Defaults: nothing is allowed

    public function testPolicyDenies(): void
    {
        $this->assertRefused('invalid_request', $this->createGrant(static fn () => null));
    }

    public function testPolicyChoosesTheError(): void
    {
        $this->assertRefused(
            'unauthorized_client',
            $this->createGrant(static fn () => throw OAuthServerException::unauthorizedClient())
        );
    }

    public function testNoTokenTypeIsEnabledByDefault(): void
    {
        $policy = new TokenExchangePolicy(static fn () => TokenExchangeApproval::impersonation());

        $this->assertRefused('invalid_request', new TokenExchangeGrant($policy));
        self::assertNull($policy->request);
    }

    public function testActorTokenTypeIsEnabledSeparately(): void
    {
        $validator = $this->createMock(TokenValidatorInterface::class);
        $validator->method('validateToken')->willReturn(new ValidatedToken('user1'));
        $grant = new TokenExchangeGrant(new TokenExchangePolicy(static fn () => TokenExchangeApproval::impersonation()));
        $grant->enableSubjectTokenType(TokenType::ACCESS_TOKEN, $validator);

        $exception = $this->assertRefused('invalid_request', $grant, [
            'actor_token' => 'x',
            'actor_token_type' => TokenType::ACCESS_TOKEN,
        ]);

        self::assertSame('The token type is not supported', $exception->getHint());
    }

    public function testPublicClient(): void
    {
        $parameters = ['client_id' => 'public', 'client_secret' => null];

        $this->assertRefused('unauthorized_client', $this->createGrant(), $parameters);

        $grant = $this->createGrant();
        $grant->allowPublicClients();

        self::assertSame('public', self::getClaims($this->exchange($grant, $parameters))['aud']);
    }

    public function testClientAuthenticationFails(): void
    {
        $this->assertRefused('invalid_client', $this->createGrant(), ['client_secret' => 'wrong']);
        $this->assertRefused('invalid_client', $this->createGrant(), ['client_id' => 'unknown']);
        self::assertNull($this->policy->request);
    }

    // Parameters

    /**
     * @return iterable<string, array{array<string, mixed>, 1?: string}>
     */
    public static function invalidRequestProvider(): iterable
    {
        $actorToken = JwtFactory::create(['sub' => 'agent']);

        yield 'no subject token' => [['subject_token' => null]];
        yield 'no subject token type' => [['subject_token_type' => null]];
        yield 'neither' => [['subject_token' => null, 'subject_token_type' => null]];
        yield 'empty subject token' => [['subject_token' => ' ']];
        yield 'subject token is a list' => [['subject_token' => ['a']]];
        yield 'subject token type is a list' => [['subject_token_type' => [TokenType::ACCESS_TOKEN]]];
        yield 'unknown subject token type' => [['subject_token_type' => 'access_token']];
        yield 'refresh token' => [['subject_token_type' => TokenType::REFRESH_TOKEN]];
        yield 'ID token' => [['subject_token_type' => TokenType::ID_TOKEN]];
        yield 'JWT' => [['subject_token_type' => TokenType::JWT]];
        yield 'actor token without type' => [['actor_token' => $actorToken]];
        yield 'actor token type without token' => [['actor_token_type' => TokenType::ACCESS_TOKEN]];
        yield 'actor token is a list' => [['actor_token' => ['a'], 'actor_token_type' => TokenType::ACCESS_TOKEN]];
        yield 'invalid actor token' => [['actor_token' => 'a.b.c', 'actor_token_type' => TokenType::ACCESS_TOKEN]];
        yield 'garbage' => [['subject_token' => "\xFF\x00\r\nX-Header: 1"]];
        yield 'expired' => [['subject_token' => JwtFactory::create(['exp' => time() - 5])]];
        yield 'revoked' => [['subject_token' => JwtFactory::create(['jti' => 'revoked'])]];
        yield 'revoked actor token' => [[
            'actor_token' => JwtFactory::create(['jti' => 'revoked']),
            'actor_token_type' => TokenType::ACCESS_TOKEN,
        ]];
        yield 'delegated actor token' => [[
            'actor_token' => JwtFactory::create(['act' => ['sub' => 'hidden']]),
            'actor_token_type' => TokenType::ACCESS_TOKEN,
        ]];
        yield 'other requested token type' => [['requested_token_type' => TokenType::REFRESH_TOKEN]];
        yield 'requested token type is a list' => [['requested_token_type' => ['a']]];
        yield 'scope is a list' => [['scope' => ['read']]];
        yield 'audience is nested' => [['audience' => [['a']]]];
        yield 'resource is nested' => [['resource' => [[self::API]]]];
        yield 'audience is a number' => [['audience' => 1]];
        yield 'audience with control characters' => [['audience' => "a\r\nb"], 'invalid_target'];
        yield 'audience is not UTF-8' => [['audience' => "\xFF"], 'invalid_target'];
        yield 'too many audiences' => [['audience' => array_fill(0, 51, 'a')], 'invalid_target'];
        yield 'relative resource' => [['resource' => '/v1'], 'invalid_target'];
        yield 'resource with fragment' => [['resource' => self::API . '#'], 'invalid_target'];
        yield 'resource with a space' => [['resource' => 'https://api.example.com/a b'], 'invalid_target'];
        yield 'resource with a line break' => [['resource' => self::API . "\n"], 'invalid_target'];
        yield 'resource with a malformed host' => [['resource' => 'https://[::1/'], 'invalid_target'];
        yield 'resource with credentials' => [['resource' => 'https://user:pass@api.example.com/'], 'invalid_target'];
        yield 'one of the resources is invalid' => [['resource' => [self::API, 'x']], 'invalid_target'];
        yield 'unknown scope' => [['scope' => 'read unknown'], 'invalid_scope'];
    }

    /**
     * @param array<string, mixed> $parameters
     */
    #[DataProvider('invalidRequestProvider')]
    public function testInvalidRequest(array $parameters, string $error = 'invalid_request'): void
    {
        $exception = $this->assertRefused($error, $this->createGrant(), $parameters);

        self::assertNull($this->policy->request);
        self::assertSame(400, $exception->generateHttpResponse(new Response())->getStatusCode());
    }

    public function testValidatorErrorIsNotSentToTheClient(): void
    {
        $exception = $this->assertRefused('invalid_request', $this->createGrant(), ['subject_token' => 'a.b.c']);

        self::assertSame('The `subject_token` is not valid', $exception->getHint());
        self::assertInstanceOf(OAuthServerException::class, $exception->getPrevious());
    }

    public function testOutageIsNotReportedAsAnInvalidToken(): void
    {
        foreach ([OAuthServerException::serverError('down'), new RuntimeException('down')] as $failure) {
            $validator = $this->createMock(TokenValidatorInterface::class);
            $validator->method('validateToken')->willThrowException($failure);
            $grant = $this->createGrant();
            $grant->enableSubjectTokenType(TokenType::ACCESS_TOKEN, $validator);

            try {
                $this->exchange($grant);
                self::fail('No exception');
            } catch (OAuthServerException | RuntimeException $exception) {
                self::assertSame($failure, $exception);
            }
        }
    }

    // Scopes

    public function testFewerScopes(): void
    {
        $response = $this->exchange($this->createGrant(), ['scope' => 'read  read']);

        self::assertSame('read', $response['scope']);
    }

    public function testScopeBeyondTheSubjectToken(): void
    {
        $this->assertRefused('invalid_scope', $this->createGrant(), ['scope' => 'read admin']);

        $grant = $this->createGrant(
            static fn () => TokenExchangeApproval::impersonation()->withScopesBeyondSubjectToken(['admin'])
        );

        self::assertSame('read admin', $this->exchange($grant, ['scope' => 'read admin'])['scope']);
        // The approval adds nothing the client has not asked for
        self::assertSame('read write', $this->exchange($grant)['scope']);
    }

    public function testPolicyLimitsTheScopes(): void
    {
        $limit = static fn (string ...$scopes) => static fn () => TokenExchangeApproval::impersonation()->withScopeLimit($scopes);

        self::assertSame('read', $this->exchange($this->createGrant($limit('read', 'admin')))['scope']);

        $this->persisted = [];
        $this->assertRefused('invalid_scope', $this->createGrant($limit()));
        $this->assertRefused('invalid_scope', $this->createGrant($limit('read')), ['scope' => 'write']);
    }

    public function testScopesOfTheRepositoryCannotExceedTheSubjectToken(): void
    {
        $this->appendedScopes = ['admin'];

        $response = $this->exchange($this->createGrant());

        self::assertSame(['read', 'write', 'admin'], $this->policy->request?->getScopes());
        self::assertSame('read write', $response['scope']);
    }

    public function testScopeRepositoryGetsTheGrantAndTheUser(): void
    {
        $this->exchange($this->createGrant());
        // The client exchanges its own token, so there is no user
        $this->exchange($this->createGrant(), ['subject_token' => JwtFactory::create(['sub' => 'gateway', 'aud' => 'gateway'])]);

        self::assertSame([[self::GRANT_TYPE, 'user1'], [self::GRANT_TYPE, null]], $this->finalizedScopesFor);
    }

    public function testSubjectTokenWithoutScopes(): void
    {
        $subjectToken = JwtFactory::create(['scopes' => []]);

        $this->assertRefused('invalid_scope', $this->createGrant(), ['subject_token' => $subjectToken, 'scope' => 'read']);
        self::assertArrayNotHasKey('scope', $this->exchange($this->createGrant(), ['subject_token' => $subjectToken]));
    }

    // Lifetime

    public function testNewTokenDoesNotOutliveTheSubjectToken(): void
    {
        $subjectToken = JwtFactory::create(['exp' => $expiry = time() + 60]);

        self::assertSame($expiry, (int) self::getClaims($this->exchange($this->createGrant(), ['subject_token' => $subjectToken]))['exp']);

        $grant = $this->createGrant(static fn () => TokenExchangeApproval::impersonation()->withLifetimeBeyondSubjectToken());

        self::assertEqualsWithDelta(300, $this->exchange($grant, ['subject_token' => $subjectToken])['expires_in'], 2);
    }

    public function testPolicyShortensTheLifetime(): void
    {
        $limit = static fn (string $lifetime) => static fn () => TokenExchangeApproval::impersonation()
            ->withMaxLifetime(new DateInterval($lifetime));

        self::assertEqualsWithDelta(30, $this->exchange($this->createGrant($limit('PT30S')))['expires_in'], 2);
        self::assertEqualsWithDelta(300, $this->exchange($this->createGrant($limit('P1D')))['expires_in'], 2);
        self::assertEqualsWithDelta(
            60,
            $this->exchange($this->createGrant($limit('PT2M')), ['subject_token' => JwtFactory::create(['exp' => time() + 60])])['expires_in'],
            2
        );
    }

    public function testSubjectTokenWithoutExpiry(): void
    {
        $response = $this->exchange($this->createGrant(), ['subject_token' => JwtFactory::create(['exp' => null])]);

        self::assertEqualsWithDelta(300, $response['expires_in'], 2);
    }

    public function testExpiryIsCheckedEvenIfTheValidatorDoesNot(): void
    {
        $validator = $this->createMock(TokenValidatorInterface::class);
        $validator->method('validateToken')->willReturn(
            new ValidatedToken('user1', expiryDateTime: new DateTimeImmutable('-1 second'))
        );
        $grant = $this->createGrant();
        $grant->enableSubjectTokenType(TokenType::JWT, $validator);

        $this->assertRefused('invalid_request', $grant, ['subject_token' => 'x', 'subject_token_type' => TokenType::JWT]);
    }

    // Delegation and impersonation

    public function testDelegationToTheActorToken(): void
    {
        $claims = self::getClaims($this->exchange(
            $this->createGrant(static fn () => TokenExchangeApproval::delegation()),
            [
                'actor_token' => JwtFactory::create(['sub' => 'agent', 'scopes' => []]),
                'actor_token_type' => TokenType::ACCESS_TOKEN,
            ]
        ));

        self::assertSame('user1', $claims['sub']);
        self::assertSame(['sub' => 'agent'], $claims['act']);
    }

    public function testDelegationToTheClientExtendsTheChain(): void
    {
        $claims = self::getClaims($this->exchange(
            $this->createGrant(static fn () => TokenExchangeApproval::delegation()),
            ['subject_token' => JwtFactory::create(['act' => ['sub' => 'service77']])]
        ));

        self::assertSame(['sub' => 'gateway', 'client_id' => 'gateway', 'act' => ['sub' => 'service77']], $claims['act']);
    }

    public function testImpersonationKeepsTheActorsOfTheSubjectToken(): void
    {
        $claims = self::getClaims($this->exchange($this->createGrant(), [
            'subject_token' => JwtFactory::create(['act' => ['sub' => 'service77']]),
        ]));

        self::assertSame(['sub' => 'service77'], $claims['act']);
    }

    public function testChainLength(): void
    {
        $subjectToken = JwtFactory::create(['act' => ['sub' => 'b', 'act' => ['sub' => 'a']]]);
        $grant = $this->createGrant(static fn () => TokenExchangeApproval::delegation());

        $grant->setMaxActorChainLength(2);
        $this->assertRefused('invalid_request', $grant, ['subject_token' => $subjectToken]);

        $grant->setMaxActorChainLength(3);
        $this->exchange($grant, ['subject_token' => $subjectToken]);

        $this->expectException(InvalidArgumentException::class);
        $grant->setMaxActorChainLength(0);
    }

    public function testEntityThatCannotCarryTheActor(): void
    {
        $this->entityClass = AccessTokenEntity::class;

        $exception = $this->assertRefused(
            'server_error',
            $this->createGrant(static fn () => TokenExchangeApproval::delegation())
        );
        self::assertInstanceOf(LogicException::class, $exception->getPrevious());

        // Nor does it forget the actors of the subject token
        $this->assertRefused('server_error', $this->createGrant(), [
            'subject_token' => JwtFactory::create(['act' => ['sub' => 'service77']]),
        ]);

        self::assertArrayHasKey('access_token', $this->exchange($this->createGrant()));
    }

    /**
     * @return iterable<string, array{array<string, mixed>, array<string, mixed>|null, bool}>
     */
    public static function mayActProvider(): iterable
    {
        yield 'actor' => [['sub' => 'agent'], ['sub' => 'agent'], true];
        yield 'other actor' => [['sub' => 'agent'], ['sub' => 'mallory'], false];
        yield 'actor of another issuer' => [['sub' => 'agent', 'iss' => 'https://a'], ['sub' => 'agent', 'iss' => 'https://b'], false];
        yield 'unknown issuer' => [['sub' => 'agent', 'iss' => 'https://a'], ['sub' => 'agent'], false];
        yield 'same issuer' => [['sub' => 'agent', 'iss' => 'https://a'], ['sub' => 'agent', 'iss' => 'https://a'], true];
        yield 'claim that cannot be compared' => [['sub' => 'agent', 'email' => 'a@b'], ['sub' => 'agent'], false];
        yield 'client instead of a user with the same identifier' => [['sub' => 'agent'], ['sub' => 'agent', 'aud' => 'agent'], false];
        yield 'client' => [['client_id' => 'agent'], ['sub' => 'agent', 'aud' => 'agent'], true];
        yield 'user instead of a client with the same identifier' => [['client_id' => 'agent', 'sub' => 'agent'], ['sub' => 'agent'], false];
        yield 'requesting client' => [['client_id' => 'gateway'], null, true];
        yield 'other client' => [['client_id' => 'frontend'], null, false];
        yield 'actor token is missing' => [['sub' => 'agent'], null, false];
        yield 'the actor counts, not the client' => [['client_id' => 'gateway'], ['sub' => 'mallory'], false];
    }

    /**
     * @param array<string, mixed>      $mayAct
     * @param array<string, mixed>|null $actorClaims
     */
    #[DataProvider('mayActProvider')]
    public function testMayAct(array $mayAct, ?array $actorClaims, bool $allowed): void
    {
        $parameters = ['subject_token' => JwtFactory::create(['may_act' => $mayAct])];

        if ($actorClaims !== null) {
            $parameters['actor_token'] = JwtFactory::create($actorClaims);
            $parameters['actor_token_type'] = TokenType::ACCESS_TOKEN;
        }

        if ($allowed) {
            self::assertArrayHasKey('access_token', $this->exchange($this->createGrant(), $parameters));
        } else {
            $this->assertRefused('invalid_request', $this->createGrant(), $parameters);
            self::assertNull($this->policy->request);
        }
    }

    public function testEmptyMayActOfACustomValidatorAllowsNobody(): void
    {
        $validator = $this->createMock(TokenValidatorInterface::class);
        $validator->method('validateToken')->willReturn(new ValidatedToken('user1', mayAct: []));
        $grant = $this->createGrant();
        $grant->enableSubjectTokenType(TokenType::JWT, $validator);

        $this->assertRefused('invalid_request', $grant, [
            'subject_token' => 'x',
            'subject_token_type' => TokenType::JWT,
            'actor_token' => JwtFactory::create(['sub' => 'agent']),
            'actor_token_type' => TokenType::ACCESS_TOKEN,
        ]);
        self::assertNull($this->policy->request);
    }

    public function testMayActIsKept(): void
    {
        $mayAct = ['sub' => 'gateway', 'client_id' => 'gateway'];
        $subjectToken = JwtFactory::create(['may_act' => $mayAct]);

        foreach ([TokenExchangeApproval::impersonation(), TokenExchangeApproval::delegation()] as $approval) {
            $response = $this->exchange($this->createGrant(static fn () => $approval), ['subject_token' => $subjectToken]);
            self::assertSame($mayAct, self::getClaims($response)['may_act']);

            // So another party cannot use the new token to get around it
            $this->persisted = [];
            $this->assertRefused('invalid_request', $this->createGrant(static fn () => $approval), [
                'client_id' => 'frontend',
                'subject_token' => $response['access_token'],
            ]);
        }

        self::assertArrayNotHasKey('may_act', self::getClaims($this->exchange($this->createGrant())));
    }

    public function testEntityThatCannotCarryMayAct(): void
    {
        $this->entityClass = AccessTokenEntity::class;

        $exception = $this->assertRefused('server_error', $this->createGrant(), [
            'subject_token' => JwtFactory::create(['may_act' => ['client_id' => 'gateway']]),
        ]);

        self::assertStringContainsString(MayActTokenInterface::class, (string) $exception->getPrevious()?->getMessage());
    }

    // Subject

    public function testClientExchangesItsOwnToken(): void
    {
        $response = $this->exchange($this->createGrant(), [
            'subject_token' => JwtFactory::create(['sub' => 'gateway', 'aud' => 'gateway']),
        ]);

        self::assertNull($this->persisted[0]->getUserIdentifier());
        self::assertSame('gateway', self::getClaims($response)['sub']);
    }

    public function testTokenOfAnotherClientDoesNotBecomeAUserToken(): void
    {
        $parameters = ['subject_token' => JwtFactory::create(['sub' => '5', 'aud' => '5'])];

        $this->assertRefused('invalid_request', $this->createGrant(), $parameters);

        $grant = $this->createGrant(static fn () => TokenExchangeApproval::impersonation()->withClientAsSubject());

        self::assertSame('5', self::getClaims($this->exchange($grant, $parameters))['sub']);
    }

    public function testUserWithTheIdentifierOfTheClientDoesNotBecomeTheClient(): void
    {
        $parameters = ['subject_token' => JwtFactory::create(['sub' => 'gateway', 'aud' => 'frontend'])];

        $this->assertRefused('invalid_request', $this->createGrant(), $parameters);
        $this->assertRefused(
            'invalid_request',
            $this->createGrant(static fn () => TokenExchangeApproval::impersonation()->withClientAsSubject()),
            $parameters
        );
    }

    // Sender-constrained tokens

    public function testSenderConstrainedTokens(): void
    {
        $bound = JwtFactory::create(['cnf' => ['jkt' => 'thumbprint']]);
        $asSubject = ['subject_token' => $bound];
        $asActor = ['actor_token' => $bound, 'actor_token_type' => TokenType::ACCESS_TOKEN];

        $this->assertRefused('invalid_request', $this->createGrant(), $asSubject);
        $this->assertRefused('invalid_request', $this->createGrant(), $asActor);

        $grant = $this->createGrant(
            static fn () => TokenExchangeApproval::impersonation()->withSenderConstrainedTokensAccepted()
        );

        self::assertArrayHasKey('access_token', $this->exchange($grant, $asSubject));
        self::assertArrayHasKey('access_token', $this->exchange($grant, $asActor));
    }

    // Resources and audiences

    public function testRequestedResourcesRestrictTheToken(): void
    {
        $claims = self::getClaims($this->exchange($this->createGrant(), ['resource' => [self::API, 'urn:example:y', self::API]]));

        self::assertSame([self::API, 'urn:example:y'], $claims['resource']);
    }

    public function testRestrictionOfTheSubjectTokenIsKept(): void
    {
        $subjectToken = JwtFactory::create(['resource' => [self::API, 'https://other.example.com']]);

        self::assertSame(
            [self::API, 'https://other.example.com'],
            self::getClaims($this->exchange($this->createGrant(), ['subject_token' => $subjectToken]))['resource']
        );
        self::assertSame(
            [self::API],
            self::getClaims($this->exchange(
                $this->createGrant(),
                ['subject_token' => $subjectToken, 'resource' => self::API]
            ))['resource']
        );

        $this->persisted = [];
        $parameters = ['subject_token' => $subjectToken, 'resource' => 'https://backend.example.com'];

        $this->assertRefused('invalid_target', $this->createGrant(), $parameters);

        $grant = $this->createGrant(
            static fn () => TokenExchangeApproval::impersonation()->withResources(['https://backend.example.com'])
        );

        self::assertSame(['https://backend.example.com'], self::getClaims($this->exchange($grant, $parameters))['resource']);
    }

    public function testAudienceNeedsAMapping(): void
    {
        $this->assertRefused('invalid_target', $this->createGrant(), ['audience' => 'backend']);

        $grant = $this->createGrant(static fn () => TokenExchangeApproval::impersonation()->withResources([self::API]));

        self::assertSame([self::API], self::getClaims($this->exchange($grant, ['audience' => 'backend']))['resource']);
    }

    public function testEntityThatCannotCarryTheResources(): void
    {
        $this->entityClass = AccessTokenEntity::class;

        $this->assertRefused('server_error', $this->createGrant(), ['resource' => self::API]);

        $grant = $this->createGrant(static fn () => TokenExchangeApproval::impersonation()->withoutResourceRestriction());

        self::assertArrayNotHasKey('resource', self::getClaims($this->exchange($grant, ['resource' => self::API, 'audience' => 'x'])));
    }

    public function testRepeatedParameters(): void
    {
        $body = http_build_query((array) self::createRequest()->getParsedBody())
            . '&audience=a&audience=&audience=b%20c&resource=urn%3Aexample%3Ab&resource=' . self::API;
        $request = self::createRequest(['audience' => 'b c', 'resource' => self::API])
            ->withHeader('Content-Type', 'application/x-www-form-urlencoded')
            ->withBody((new StreamFactory())->createStream($body));
        $decide = static fn () => TokenExchangeApproval::impersonation()->withResources([self::API]);

        $this->createServer($this->createGrant($decide))->respondToAccessTokenRequest($request, new Response());

        self::assertSame(['a', 'b c'], $this->policy->request?->getAudiences());
        self::assertSame(['urn:example:b', self::API], $this->policy->request->getResources());

        // A middleware has replaced the parsed parameters
        $request = $request->withParsedBody(['audience' => 'z', 'resource' => null] + (array) $request->getParsedBody());
        $this->createServer($this->createGrant($decide))->respondToAccessTokenRequest($request, new Response());

        self::assertSame(['z'], $this->policy->request?->getAudiences());
        self::assertSame([], $this->policy->request->getResources());
    }

    public function testTooManyRepeatedParameters(): void
    {
        $body = implode('&', array_map(static fn (int $i): string => 'audience=' . $i, range(1, 51)));
        $request = self::createRequest(['audience' => '51'])
            ->withHeader('Content-Type', 'application/x-www-form-urlencoded')
            ->withBody((new StreamFactory())->createStream($body));

        $this->expectException(OAuthServerException::class);
        $this->expectExceptionCode(16);

        $this->createServer($this->createGrant())->respondToAccessTokenRequest($request, new Response());
    }

    /**
     * @param array<string, mixed> $parsed
     */
    private static function createFormRequest(array $parsed, string $body): ServerRequest
    {
        return self::createRequest($parsed)
            ->withHeader('Content-Type', 'application/x-www-form-urlencoded')
            ->withBody((new StreamFactory())->createStream($body));
    }

    public function testOnlyAFormIsReadAgain(): void
    {
        $decide = static fn () => TokenExchangeApproval::impersonation()->withResources([self::API]);
        $request = self::createFormRequest(['audience' => 'b'], 'audience=a&audience=b')
            ->withHeader('Content-Type', 'text/plain');

        $this->createServer($this->createGrant($decide))->respondToAccessTokenRequest($request, new Response());

        self::assertSame(['b'], $this->policy->request?->getAudiences());
    }

    public function testPositionInTheBodyIsKept(): void
    {
        $request = self::createFormRequest(['resource' => self::API], 'resource=' . self::API);
        $request->getBody()->seek(5);

        $this->createServer($this->createGrant())->respondToAccessTokenRequest($request, new Response());

        self::assertSame(5, $request->getBody()->tell());
    }

    public function testLargeBody(): void
    {
        $server = $this->createServer($this->createGrant());
        $tokens = 'subject_token=' . str_repeat('a', 65536) . '&actor_token=' . str_repeat('b', 65536);
        $request = self::createFormRequest(['resource' => self::API], $tokens . '&resource=urn%3Aexample%3Ab&resource=' . self::API);

        // Two of the longest tokens that are accepted still leave room for everything else
        $server->respondToAccessTokenRequest($request, new Response());
        self::assertSame(['urn:example:b', self::API], $this->policy->request?->getResources());

        $this->policy->request = null;
        $this->persisted = [];

        foreach (['resource', 'audience'] as $parameter) {
            $request = self::createFormRequest([$parameter => 'urn:example:b'], str_repeat('&', 262144) . $parameter . '=urn:example:b');

            try {
                $server->respondToAccessTokenRequest($request, new Response());
                self::fail('The body is too large');
            } catch (OAuthServerException $exception) {
                self::assertSame('invalid_request', $exception->getErrorType());
                self::assertSame(413, $exception->getHttpStatusCode());
            }

            self::assertNull($this->policy->request);
            self::assertSame([], $this->persisted);
        }
    }

    // Integration

    /**
     * Run requests that take turns whenever the repository waits for I/O, however often that is.
     *
     * @param array<string, Closure(): (ResponseInterface|OAuthServerException)> $requests
     *
     * @return array<string, ResponseInterface|OAuthServerException>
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

    public function testConcurrentExchanges(): void
    {
        $decide = static fn () => TokenExchangeApproval::delegation();
        $expiry = ['gateway' => time() + 60, 'frontend' => time() + 120];
        $request = static fn (string $client) => self::createRequest([
            'client_id' => $client,
            'subject_token' => JwtFactory::create(['sub' => 'user of ' . $client, 'exp' => $expiry[$client]]),
            'resource' => 'https://' . $client . '.example.com',
        ]);

        // The repository waits for I/O, and the other request runs in the meantime
        $this->changeNewToken = static function (): void {
            Fiber::suspend();
        };
        $server = $this->createServer($this->createGrant($decide));
        $respond = static fn (string $client) => $server->respondToAccessTokenRequest($request($client), new Response());
        $responses = self::takeTurns([
            'gateway' => static fn () => $respond('gateway'),
            'frontend' => static fn () => $respond('frontend'),
        ]);

        foreach ($responses as $client => $response) {
            self::assertInstanceOf(ResponseInterface::class, $response);
            $claims = self::getClaims(json_decode((string) $response->getBody(), true));

            self::assertSame($client, $claims['aud']);
            self::assertSame('user of ' . $client, $claims['sub']);
            self::assertSame(['sub' => $client, 'client_id' => $client], $claims['act']);
            self::assertSame(['https://' . $client . '.example.com'], $claims['resource']);
            self::assertSame($expiry[$client], (int) $claims['exp']);
        }

        // Without the server there are no copies of the grant. It notices that the restrictions are not the right ones.
        $grant = $this->createGrant($decide);
        $this->createServer($grant);
        $respond = static function (string $client) use ($grant, $request): OAuthServerException {
            try {
                $grant->respondToAccessTokenRequest($request($client), new BearerTokenResponse(), new DateInterval('PT5M'));
            } catch (OAuthServerException $exception) {
                return $exception;
            }

            self::fail('The restrictions of the other request were used');
        };
        $exceptions = self::takeTurns([
            'gateway' => static fn () => $respond('gateway'),
            'frontend' => static fn () => $respond('frontend'),
        ]);

        foreach ($exceptions as $exception) {
            self::assertInstanceOf(OAuthServerException::class, $exception);
            self::assertSame('server_error', $exception->getErrorType());
        }
    }

    public function testValuesThatAreNotPartOfTheExchange(): void
    {
        $changes = [
            static fn (ExchangedAccessTokenEntity $token) => $token->setActor(new Actor(['sub' => 'other'])),
            static fn (ExchangedAccessTokenEntity $token) => $token->setMayAct(['sub' => 'other']),
            static fn (ExchangedAccessTokenEntity $token) => $token->setResources([self::API]),
        ];

        foreach ($changes as $change) {
            $this->changeNewToken = $change;

            // Nothing is persisted
            $exception = $this->assertRefused('server_error', $this->createGrant());
            self::assertInstanceOf(LogicException::class, $exception->getPrevious());
        }
    }

    public function testCustomResponseCanReadTheIssuedTokenType(): void
    {
        $responseType = new class () extends BearerTokenResponse {
            // Must not get in the way of the property of the parent
            public int $issuedTokenType = 1;

            public function generateHttpResponse(ResponseInterface $response): ResponseInterface
            {
                $response->getBody()->write((string) json_encode(['issued_token_type' => $this->getIssuedTokenType()]));

                return $response;
            }
        };

        $response = $this->createServer($this->createGrant(), $responseType)
            ->respondToAccessTokenRequest(self::createRequest(), new Response());

        self::assertSame(
            ['issued_token_type' => TokenType::ACCESS_TOKEN],
            json_decode((string) $response->getBody(), true)
        );
    }

    public function testResponseTypeWithoutSupport(): void
    {
        $this->expectException(OAuthServerException::class);
        $this->expectExceptionCode(7);

        $this->createServer($this->createGrant(), new StubResponseType())
            ->respondToAccessTokenRequest(self::createRequest(), new Response());
    }

    public function testResourceServerSeesTheActor(): void
    {
        $validator = new BearerTokenValidator($this->createAccessTokenRepository());
        $validator->setPublicKey(new CryptKey('file://' . __DIR__ . '/../Stubs/public.key'));
        $authorize = static fn (array $response) => $validator->validateAuthorization(
            (new ServerRequest())
                ->withAttribute('oauth_actor', 'set by something else')
                ->withHeader('Authorization', 'Bearer ' . $response['access_token'])
        );

        $request = $authorize($this->exchange($this->createGrant(static fn () => TokenExchangeApproval::delegation())));

        self::assertSame('user1', $request->getAttribute('oauth_user_id'));
        self::assertSame(['sub' => 'gateway', 'client_id' => 'gateway'], $request->getAttribute('oauth_actor'));

        $request = $authorize($this->exchange($this->createGrant()));

        self::assertArrayNotHasKey('oauth_actor', $request->getAttributes());
    }

    public function testOtherGrantTypesAreIgnored(): void
    {
        self::assertTrue($this->createGrant()->canRespondToAccessTokenRequest(self::createRequest()));
        self::assertFalse($this->createGrant()->canRespondToAccessTokenRequest(self::createRequest(['grant_type' => 'password'])));
        self::assertFalse($this->createGrant()->canRespondToAccessTokenRequest(self::createRequest(['grant_type' => [self::GRANT_TYPE]])));
    }

    public function testOverrideThatSkipsTheRestrictions(): void
    {
        $repository = $this->createAccessTokenRepository();
        $approval = TokenExchangeApproval::delegation();
        $policy = new TokenExchangePolicy(static function () use (&$approval): TokenExchangeApproval {
            return $approval;
        });
        $grant = new class ($policy, $repository) extends TokenExchangeGrant {
            public function __construct(TokenExchangePolicy $policy, private AccessTokenRepositoryInterface $tokens)
            {
                parent::__construct($policy);
            }

            /**
             * @param ScopeEntityInterface[] $scopes
             */
            protected function issueAccessToken(
                DateInterval $accessTokenTTL,
                ClientEntityInterface $client,
                ?string $userIdentifier,
                array $scopes = []
            ): AccessTokenEntityInterface {
                $accessToken = $this->tokens->getNewToken($client, $scopes, $userIdentifier);
                $accessToken->setIdentifier('custom');
                $accessToken->setExpiryDateTime((new DateTimeImmutable())->add($accessTokenTTL));
                $accessToken->setPrivateKey($this->privateKey);

                return $accessToken;
            }
        };
        $grant->enableSubjectTokenType(
            TokenType::ACCESS_TOKEN,
            new IssuedAccessTokenValidator($repository, 'file://' . __DIR__ . '/../Stubs/public.key')
        );

        $approvals = [
            'actor' => $approval,
            'expiry' => TokenExchangeApproval::impersonation()->withMaxLifetime(new DateInterval('PT1M')),
            'resources' => TokenExchangeApproval::impersonation()->withResources([self::API]),
        ];

        foreach ($approvals as $nextApproval) {
            $approval = $nextApproval;
            $exception = $this->assertRefused('server_error', $grant);

            self::assertInstanceOf(LogicException::class, $exception->getPrevious());
        }

        $approval = TokenExchangeApproval::impersonation();
        $this->assertRefused('server_error', $grant, [
            'subject_token' => JwtFactory::create(['may_act' => ['client_id' => 'gateway']]),
        ]);

        // There was nothing to restrict
        self::assertArrayHasKey('access_token', $this->exchange($grant));
    }
}
