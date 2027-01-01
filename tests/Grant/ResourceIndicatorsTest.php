<?php

declare(strict_types=1);

namespace LeagueTests\Grant;

use Closure;
use DateInterval;
use DateTimeImmutable;
use Fiber;
use Laminas\Diactoros\Response;
use Laminas\Diactoros\ServerRequest;
use Laminas\Diactoros\StreamFactory;
use Laminas\Diactoros\Uri;
use Lcobucci\JWT\Encoding\JoseEncoder;
use Lcobucci\JWT\Token\Parser;
use Lcobucci\JWT\UnencryptedToken;
use League\OAuth2\Server\AuthorizationServer;
use League\OAuth2\Server\CryptKey;
use League\OAuth2\Server\Entities\AccessTokenEntityInterface;
use League\OAuth2\Server\Entities\ClientEntityInterface;
use League\OAuth2\Server\Entities\ResourceRestrictedTokenInterface;
use League\OAuth2\Server\Entities\ScopeEntityInterface;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\Grant\AuthCodeGrant;
use League\OAuth2\Server\Grant\ClientCredentialsGrant;
use League\OAuth2\Server\Grant\DeviceCodeGrant;
use League\OAuth2\Server\Grant\ImplicitGrant;
use League\OAuth2\Server\Grant\PasswordGrant;
use League\OAuth2\Server\Grant\RefreshTokenGrant;
use League\OAuth2\Server\Repositories\AccessTokenRepositoryInterface;
use League\OAuth2\Server\Repositories\AuthCodeRepositoryInterface;
use League\OAuth2\Server\Repositories\ClientRepositoryInterface;
use League\OAuth2\Server\Repositories\DeviceCodeRepositoryInterface;
use League\OAuth2\Server\Repositories\RefreshTokenRepositoryInterface;
use League\OAuth2\Server\Repositories\ScopeRepositoryInterface;
use League\OAuth2\Server\Repositories\UserRepositoryInterface;
use League\OAuth2\Server\RequestAccessTokenResourcesEvent;
use League\OAuth2\Server\RequestEvent;
use League\OAuth2\Server\RequestTypes\AuthorizationRequest;
use League\OAuth2\Server\RequestTypes\AuthorizationRequestInterface;
use League\OAuth2\Server\ResponseTypes\AbstractResponseType;
use League\OAuth2\Server\ResponseTypes\BearerTokenResponse;
use League\OAuth2\Server\ResponseTypes\RedirectResponse;
use League\OAuth2\Server\ResponseTypes\ResponseTypeInterface;
use LeagueTests\Stubs\AccessTokenEntity;
use LeagueTests\Stubs\AuthCodeEntity;
use LeagueTests\Stubs\ClientEntity;
use LeagueTests\Stubs\CryptTraitStub;
use LeagueTests\Stubs\DeviceCodeEntity;
use LeagueTests\Stubs\RefreshTokenEntity;
use LeagueTests\Stubs\ResourceRestrictedAccessTokenEntity;
use LeagueTests\Stubs\ScopeEntity;
use LeagueTests\Stubs\SuspendBeforeIssuingTrait;
use LeagueTests\Stubs\UserEntity;
use LogicException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\StreamInterface;

use function array_filter;
use function array_keys;
use function array_map;
use function http_build_query;
use function implode;
use function is_string;
use function json_decode;
use function json_encode;
use function parse_str;
use function parse_url;
use function str_repeat;
use function strlen;
use function time;

use const JSON_THROW_ON_ERROR;
use const PHP_URL_FRAGMENT;
use const PHP_URL_QUERY;

/**
 * RFC 8707 across all grants, from the request to the HTTP response.
 */
class ResourceIndicatorsTest extends TestCase
{
    private const A = 'https://a.example.com/';
    private const B = 'https://b.example.com/';
    private const C = 'https://c.example.com/';

    private const REDIRECT_URI = 'https://client.example.com/cb';

    private CryptTraitStub $crypt;

    /**
     * @var class-string<AccessTokenEntityInterface>
     */
    private string $accessTokenClass = ResourceRestrictedAccessTokenEntity::class;

    private int $persistedAccessTokens = 0;

    /**
     * @var string[]
     */
    private array $revoked = [];

    /**
     * Called whenever the repository creates an access token
     */
    private ?Closure $onNewToken = null;

    protected function setUp(): void
    {
        $this->crypt = new CryptTraitStub();
    }

    /**
     * @return iterable<string, array{array<string, string>}>
     */
    public static function provideInitialGrants(): iterable
    {
        yield 'password' => [['grant_type' => 'password', 'username' => 'u', 'password' => 'p']];
        yield 'device code' => [[
            'grant_type'  => 'urn:ietf:params:oauth:grant-type:device_code',
            'device_code' => 'device-code',
        ]];
        yield 'client credentials' => [['grant_type' => 'client_credentials']];
    }

    /**
     * @param array<string, string> $body
     */
    #[DataProvider('provideInitialGrants')]
    public function testInitialGrantIsBoundToTheRequestedResources(array $body): void
    {
        $response = $this->requestToken($this->createServer(), $body + ['resource' => [self::A, self::B, self::A]]);

        self::assertSame([self::A, self::B], $this->resourcesOf($response));

        if (isset($response['refresh_token'])) {
            self::assertSame([self::A, self::B], $this->refreshTokenPayload($response)['resources'] ?? null);
        }
    }

    /**
     * @param array<string, string> $body
     */
    #[DataProvider('provideInitialGrants')]
    public function testWithoutResourceNothingChanges(array $body): void
    {
        $this->accessTokenClass = AccessTokenEntity::class;

        foreach ([$body, $body + ['resource' => '']] as $parameters) {
            $response = $this->requestToken($this->createServer(), $parameters);

            self::assertNull($this->resourcesOf($response));

            if (isset($response['refresh_token'])) {
                self::assertSame(
                    ['client_id', 'refresh_token_id', 'access_token_id', 'scopes', 'user_id', 'expire_time'],
                    array_keys($this->refreshTokenPayload($response))
                );
            }
        }
    }

    /**
     * @param array<string, string> $body
     */
    #[DataProvider('provideInitialGrants')]
    public function testInitialGrantRejectsMalformedResource(array $body): void
    {
        $this->assertInvalidTarget($this->createServer(), $body + ['resource' => 'not-a-uri']);
    }

    /**
     * @param array<string, string> $body
     */
    #[DataProvider('provideInitialGrants')]
    public function testListenerCanDenyInitialGrant(array $body): void
    {
        $server = $this->createServer();
        $this->listen($server, static function (RequestAccessTokenResourcesEvent $event): void {
            $event->denyRequest('Unknown resource');
            $event->setResources([self::A]);
        });

        $exception = $this->assertInvalidTarget($server, $body);

        self::assertSame('Unknown resource', $exception->getHint());
    }

    /**
     * @param array<string, string> $body
     */
    #[DataProvider('provideInitialGrants')]
    public function testUnsupportedAccessTokenEntityFailsInsteadOfIgnoringTheResource(array $body): void
    {
        $this->accessTokenClass = AccessTokenEntity::class;
        $server = $this->createServer();

        try {
            $this->requestToken($server, $body + ['resource' => self::A]);
            self::fail('The resource was ignored');
        } catch (LogicException) {
            self::assertSame(0, $this->persistedAccessTokens);
        }
    }

    public function testUnsupportedAccessTokenEntityFailsBeforeConsent(): void
    {
        $this->accessTokenClass = AccessTokenEntity::class;

        $this->expectException(LogicException::class);
        $this->expectExceptionMessage(ResourceRestrictedTokenInterface::class);

        $this->createServer()->validateAuthorizationRequest($this->authorizationRequest('code', [self::A]));
    }

    public function testUnsupportedAccessTokenEntityDoesNotUseUpTheRefreshToken(): void
    {
        $this->accessTokenClass = AccessTokenEntity::class;
        $server = $this->createServer();
        $this->listen($server, static function (RequestAccessTokenResourcesEvent $event): void {
            $event->setResources([self::A]);
        });

        try {
            $this->requestToken($server, [
                'grant_type'    => 'refresh_token',
                'refresh_token' => $this->encryptedRefreshToken([]),
            ]);
            self::fail('The resource was ignored');
        } catch (LogicException) {
            self::assertSame([], $this->revoked);
        }
    }

    public function testNumberOfResourcesIsLimited(): void
    {
        $server = $this->createServer();
        $resources = [];

        for ($i = 0; $i < 51; $i++) {
            $resources[] = self::A . $i;
        }

        $exception = $this->assertInvalidTarget($server, ['grant_type' => 'client_credentials', 'resource' => $resources]);
        self::assertSame('Too many resource indicators', $exception->getHint());

        // PHP drops all but the last of these, but they are restored from the raw body
        $body = (new StreamFactory())->createStream('resource=' . implode('&resource=', $resources));
        $request = $this->tokenRequest(['grant_type' => 'client_credentials', 'resource' => self::A . 50])
            ->withHeader('Content-Type', 'application/x-www-form-urlencoded')
            ->withBody($body);

        $this->expectExceptionObject(OAuthServerException::invalidTarget('Too many resource indicators'));

        $server->respondToAccessTokenRequest($request, new Response());
    }

    public function testOverrideOfIssueAccessTokenAppliesToResources(): void
    {
        $grant = new class () extends ClientCredentialsGrant {
            /**
             * @param ScopeEntityInterface[] $scopes
             */
            protected function issueAccessToken(
                DateInterval $accessTokenTTL,
                ClientEntityInterface $client,
                ?string $userIdentifier,
                array $scopes = []
            ): AccessTokenEntityInterface {
                return parent::issueAccessToken(new DateInterval('PT1M'), $client, $userIdentifier, $scopes);
            }
        };
        $server = $this->createServer();
        $server->enableGrantType($grant, new DateInterval('P1D'));

        $response = $this->requestToken($server, ['grant_type' => 'client_credentials', 'resource' => self::A]);

        self::assertLessThanOrEqual(60, $response['expires_in']);
        self::assertSame([self::A], $this->resourcesOf($response));
    }

    public function testOverrideOfIssueAccessTokenCannotDropTheResources(): void
    {
        $grant = new class () extends ClientCredentialsGrant {
            /**
             * @param ScopeEntityInterface[] $scopes
             */
            protected function issueAccessToken(
                DateInterval $accessTokenTTL,
                ClientEntityInterface $client,
                ?string $userIdentifier,
                array $scopes = []
            ): AccessTokenEntityInterface {
                return $this->accessTokenRepository->getNewToken($client, $scopes, $userIdentifier);
            }
        };
        $server = $this->createServer();
        $server->enableGrantType($grant);

        $this->expectException(LogicException::class);
        $this->expectExceptionMessage('must keep the resources');

        $this->requestToken($server, ['grant_type' => 'client_credentials', 'resource' => self::A]);
    }

    public function testResourcesDoNotStayInTheGrant(): void
    {
        $grant = new class () extends ClientCredentialsGrant {
            /**
             * @param list<non-empty-string> $resources
             */
            public function issue(ClientEntityInterface $client, array $resources): AccessTokenEntityInterface
            {
                $this->issueResourceRestrictedAccessToken(new DateInterval('PT1H'), $client, null, [], $resources);

                return $this->issueAccessToken(new DateInterval('PT1H'), $client, null);
            }
        };
        $this->createServer()->enableGrantType($grant);

        $accessToken = $grant->issue(new ClientEntity(), [self::A]);

        self::assertInstanceOf(ResourceRestrictedTokenInterface::class, $accessToken);
        self::assertSame([], $accessToken->getResources());
    }

    /**
     * Run requests at the same time. Whenever one waits, the next one continues.
     *
     * @param array<string, Closure(): mixed> $requests
     *
     * @return array<string, mixed>
     */
    private function runConcurrently(array $requests): array
    {
        $fibers = array_map(static fn (Closure $request): Fiber => new Fiber($request), $requests);

        foreach ($fibers as $fiber) {
            $fiber->start();
        }

        while ($waiting = array_filter($fibers, static fn (Fiber $fiber): bool => !$fiber->isTerminated())) {
            foreach ($waiting as $fiber) {
                $fiber->resume();
            }
        }

        return array_map(static fn (Fiber $fiber): mixed => $fiber->getReturn(), $fibers);
    }

    public function testConcurrentRequestsDoNotShareResources(): void
    {
        $server = $this->createServer();
        $grant = new class () extends ClientCredentialsGrant {
            use SuspendBeforeIssuingTrait;
        };
        $server->enableGrantType($grant);

        $request = fn (array $body): Closure => fn (): mixed => $this->resourcesOf(
            $this->requestToken($server, $body + ['grant_type' => 'client_credentials'])
        );

        self::assertSame(['a' => [self::A], 'none' => null, 'b' => [self::B]], $this->runConcurrently([
            'a' => $request(['resource' => self::A]),
            'none' => $request([]),
            'b' => $request(['resource' => self::B]),
        ]));
    }

    public function testConcurrentAuthorizationsDoNotShareResources(): void
    {
        $server = $this->createServer();
        $grant = new class (new DateInterval('PT10M')) extends ImplicitGrant {
            use SuspendBeforeIssuingTrait;
        };
        $server->enableGrantType($grant);

        $complete = function (string $resource) use ($server): Closure {
            $authRequest = $server->validateAuthorizationRequest($this->authorizationRequest('token', $resource));
            $authRequest->setUser(new UserEntity());
            $authRequest->setAuthorizationApproved(true);

            return function () use ($server, $authRequest): mixed {
                $location = $server->completeAuthorizationRequest($authRequest, new Response())->getHeaderLine('Location');
                parse_str((string) parse_url($location, PHP_URL_FRAGMENT), $response);

                return $this->resourcesOf($response);
            };
        };

        self::assertSame(['a' => [self::A], 'none' => null, 'b' => [self::B]], $this->runConcurrently([
            'a' => $complete(self::A),
            'none' => $complete(''),
            'b' => $complete(self::B),
        ]));
    }

    public function testRepositoryThatWaitsDoesNotMixUpResourcesOfASharedGrant(): void
    {
        $grant = new ClientCredentialsGrant();
        $this->createServer()->enableGrantType($grant);
        $this->onNewToken = static function (): void {
            Fiber::suspend();
        };

        // Without the server there are no copies of the grant
        $request = fn (array $body): Closure => function () use ($grant, $body): mixed {
            $responseType = new BearerTokenResponse();
            $grant->respondToAccessTokenRequest(
                $this->tokenRequest($body + ['grant_type' => 'client_credentials']),
                $responseType,
                new DateInterval('PT1H')
            );

            return $this->resourcesOf(
                (array) json_decode((string) $responseType->generateHttpResponse(new Response())->getBody(), true)
            );
        };

        self::assertSame(['a' => [self::A], 'none' => null, 'b' => [self::B]], $this->runConcurrently([
            'a' => $request(['resource' => self::A]),
            'none' => $request([]),
            'b' => $request(['resource' => self::B]),
        ]));
    }

    public function testFullCodeFlow(): void
    {
        $server = $this->createServer();
        $code = $this->authorize($server, [self::A, self::B]);

        // The access token is narrowed, the refresh token is not (RFC 8707 section 2.2)
        $first = $this->requestToken($server, $this->codeExchange($code) + ['resource' => self::A]);
        self::assertSame([self::A], $this->resourcesOf($first));
        self::assertSame([self::A, self::B], $this->refreshTokenPayload($first)['resources'] ?? null);

        // So another resource of the grant is available on refresh
        $second = $this->refresh($server, $first, ['resource' => self::B]);
        self::assertSame([self::B], $this->resourcesOf($second));
        self::assertSame([self::A, self::B], $this->refreshTokenPayload($second)['resources'] ?? null);

        // Omitted means the full original set
        $third = $this->refresh($server, $second);
        self::assertSame([self::A, self::B], $this->resourcesOf($third));
        self::assertSame([self::A, self::B], $this->refreshTokenPayload($third)['resources'] ?? null);
    }

    public function testCodeExchangeCannotWidenTheGrant(): void
    {
        $server = $this->createServer();
        $code = $this->authorize($server, [self::A]);

        $this->assertInvalidTarget($server, $this->codeExchange($code) + ['resource' => [self::A, self::C]]);
    }

    /**
     * @param string|string[] $resource
     */
    #[TestWith([self::C])]
    #[TestWith([[self::A, self::C]])]
    #[TestWith(['https://a.example.com'])]
    #[TestWith(['malformed'])]
    public function testRefreshCannotWidenTheGrant(string|array $resource): void
    {
        $this->assertInvalidTarget($this->createServer(), [
            'grant_type'    => 'refresh_token',
            'refresh_token' => $this->encryptedRefreshToken(['resources' => [self::A, self::B]]),
            'resource'      => $resource,
        ]);

        // The refresh token is still usable
        self::assertSame([], $this->revoked);
    }

    public function testOldRefreshTokenStaysUnrestricted(): void
    {
        $server = $this->createServer();
        $body = ['grant_type' => 'refresh_token', 'refresh_token' => $this->encryptedRefreshToken([])];

        $response = $this->requestToken($server, $body);

        self::assertNull($this->resourcesOf($response));
        self::assertArrayNotHasKey('resources', $this->refreshTokenPayload($response));

        // The resource owner never approved a resource, same as for an authorization code without resources
        $this->persistedAccessTokens = 0;
        $this->assertInvalidTarget($server, $body + ['resource' => self::A]);
    }

    /**
     * @return iterable<string, array{mixed}>
     */
    public static function provideMalformedPayloads(): iterable
    {
        yield 'null' => [null];
        yield 'string' => [self::A];
        yield 'object' => [['a' => self::A]];
        yield 'empty entry' => [[self::A, '']];
        yield 'non-string entry' => [[self::A, 1]];
    }

    #[DataProvider('provideMalformedPayloads')]
    public function testMalformedResourcesInPayloadsFail(mixed $resources): void
    {
        $server = $this->createServer();
        $requests = [
            [
                'grant_type'    => 'refresh_token',
                'refresh_token' => $this->encryptedRefreshToken(['resources' => $resources]),
            ],
            $this->codeExchange($this->crypt->doEncrypt(json_encode([
                'client_id'    => 'foo',
                'redirect_uri' => self::REDIRECT_URI,
                'auth_code_id' => 'id',
                'scopes'       => [],
                'user_id'      => '123',
                'expire_time'  => time() + 60,
                'resources'    => $resources,
            ], JSON_THROW_ON_ERROR))),
        ];

        foreach ($requests as $body) {
            try {
                $this->requestToken($server, $body);
                self::fail('The malformed payload was accepted');
            } catch (OAuthServerException $e) {
                self::assertSame('invalid_grant', $e->getErrorType());
            }
        }

        self::assertSame(0, $this->persistedAccessTokens);
        self::assertSame([], $this->revoked);
    }

    public function testEventIsEmittedOnRefresh(): void
    {
        $server = $this->createServer();
        $events = [];
        $this->listen($server, static function (RequestAccessTokenResourcesEvent $event) use (&$events): void {
            $events[] = $event;
            $event->setResources([self::A]);
        });

        $response = $this->requestToken($server, [
            'grant_type'    => 'refresh_token',
            'refresh_token' => $this->encryptedRefreshToken(['resources' => [self::A, self::B], 'scopes' => ['s']]),
        ]);

        self::assertCount(1, $events);
        self::assertSame('foo', $events[0]->getClient()->getIdentifier());
        self::assertSame('123', $events[0]->getUserIdentifier());
        self::assertSame(['s'], array_map(static fn ($scope) => $scope->getIdentifier(), $events[0]->getScopes()));
        self::assertSame([self::A], $this->resourcesOf($response));
        self::assertSame([self::A, self::B], $this->refreshTokenPayload($response)['resources'] ?? null);
    }

    public function testDenialOnRefreshKeepsTheRefreshToken(): void
    {
        $server = $this->createServer();
        $this->listen($server, static fn (RequestAccessTokenResourcesEvent $event) => $event->denyRequest());

        $this->assertInvalidTarget($server, [
            'grant_type'    => 'refresh_token',
            'refresh_token' => $this->encryptedRefreshToken(['resources' => [self::A]]),
        ]);

        self::assertSame([], $this->revoked);
    }

    public function testListenerThatFiltersOutEverythingDeniesTheRequest(): void
    {
        $server = $this->createServer();
        $this->listen($server, static function (RequestAccessTokenResourcesEvent $event): void {
            $event->setResources(array_filter($event->getResources(), static fn ($resource) => $resource === self::B));
        });
        $body = ['grant_type' => 'client_credentials'];

        $this->assertInvalidTarget($server, $body + ['resource' => self::A]);

        // The keys left by array_filter() must not turn the claim into an object
        self::assertSame([self::B], $this->resourcesOf($this->requestToken($server, $body + ['resource' => [self::A, self::B]])));

        // Nothing requested, nothing removed
        self::assertNull($this->resourcesOf($this->requestToken($server, $body)));
    }

    public function testRestrictionCanBeRemovedExplicitly(): void
    {
        $server = $this->createServer();
        $this->listen($server, static fn (RequestAccessTokenResourcesEvent $event) => $event->removeRestriction());

        $response = $this->requestToken($server, ['grant_type' => 'client_credentials', 'resource' => self::A]);

        self::assertNull($this->resourcesOf($response));
    }

    /**
     * Some clients send the parameter with every request.
     */
    public function testClientCanRepeatItsResourceAfterTheRestrictionWasRemoved(): void
    {
        $server = $this->createServer();
        $this->listen($server, static fn (RequestAccessTokenResourcesEvent $event) => $event->removeRestriction());

        $initialRequests = [
            ['grant_type' => 'password', 'username' => 'u', 'password' => 'p', 'resource' => self::A],
            ['grant_type' => 'urn:ietf:params:oauth:grant-type:device_code', 'device_code' => 'device-code', 'resource' => self::A],
            $this->codeExchange($this->authorize($server, [self::A])) + ['resource' => self::A],
        ];

        foreach ($initialRequests as $body) {
            $response = $this->requestToken($server, $body);
            self::assertNull($this->resourcesOf($response));
            self::assertSame([self::A], $this->refreshTokenPayload($response)['resources'] ?? null);

            $response = $this->refresh($server, $response, ['resource' => self::A]);
            self::assertNull($this->resourcesOf($response));

            // But no other one
            $this->assertInvalidTarget($server, [
                'grant_type'    => 'refresh_token',
                'refresh_token' => $response['refresh_token'],
                'resource'      => self::B,
            ]);
        }
    }

    public function testClientThatNeverAskedForAResourceCannotDoSoOnRefresh(): void
    {
        $server = $this->createServer();
        $this->listen($server, static fn (RequestAccessTokenResourcesEvent $event) => $event->removeRestriction());

        $response = $this->requestToken($server, ['grant_type' => 'password', 'username' => 'u', 'password' => 'p']);
        self::assertArrayNotHasKey('resources', $this->refreshTokenPayload($response));

        $this->assertInvalidTarget($server, [
            'grant_type'    => 'refresh_token',
            'refresh_token' => $response['refresh_token'],
            'resource'      => self::A,
        ]);
    }

    /**
     * Documented in {@see RequestAccessTokenResourcesEvent::removeRestriction()}.
     */
    public function testRemovingTheRestrictionOfAnAuthorizationRequestForgetsTheResources(): void
    {
        $server = $this->createServer();
        $this->listen(
            $server,
            static fn (RequestAccessTokenResourcesEvent $event) => $event->removeRestriction(),
            RequestEvent::AUTHORIZATION_RESOURCES_RESOLVING
        );
        $code = $this->authorize($server, [self::A]);

        $this->assertInvalidTarget($server, $this->codeExchange($code) + ['resource' => self::A]);
        self::assertNull($this->resourcesOf($this->requestToken($server, $this->codeExchange($code))));
    }

    public function testDefaultSetOnRefreshIsStored(): void
    {
        $server = $this->createServer();
        $this->listen($server, static fn (RequestAccessTokenResourcesEvent $event) => $event->setResources([self::A]));

        $response = $this->requestToken($server, [
            'grant_type'    => 'refresh_token',
            'refresh_token' => $this->encryptedRefreshToken([]),
        ]);

        self::assertSame([self::A], $this->resourcesOf($response));
        self::assertSame([self::A], $this->refreshTokenPayload($response)['resources'] ?? null);
    }

    #[TestWith(['http://[2001:db8::1]:8080/a?b=(c)'])]
    #[TestWith(['urn:example:api'])]
    #[TestWith(['https://api.example.com/%5Bx%5D'])]
    public function testValidResources(string $resource): void
    {
        $response = $this->requestToken($this->createServer(), ['grant_type' => 'client_credentials', 'resource' => $resource]);

        self::assertSame([$resource], $this->resourcesOf($response));
    }

    #[TestWith([1])]
    #[TestWith([1.5])]
    #[TestWith([true])]
    #[TestWith([false])]
    public function testResourceOfAnotherTypeIsNotIgnored(mixed $resource): void
    {
        $this->expectExceptionObject(OAuthServerException::invalidRequest('resource'));

        $this->requestToken($this->createServer(), ['grant_type' => 'client_credentials', 'resource' => $resource]);
    }

    public function testSettingResourcesRevertsAnExplicitRemoval(): void
    {
        $server = $this->createServer();
        $this->listen($server, static function (RequestAccessTokenResourcesEvent $event): void {
            $event->removeRestriction();
            $event->setResources([]);
        });

        $this->assertInvalidTarget($server, ['grant_type' => 'client_credentials', 'resource' => self::A]);
    }

    public function testListenerCannotSetInvalidValues(): void
    {
        $server = $this->createServer();
        $this->listen($server, static function (RequestAccessTokenResourcesEvent $event): void {
            $event->setResources(['']);
        });

        $this->expectException(LogicException::class);

        $this->requestToken($server, ['grant_type' => 'client_credentials']);
    }

    public function testDefaultResourceSurvivesRefresh(): void
    {
        $server = $this->createServer();
        $this->listen($server, static function (RequestAccessTokenResourcesEvent $event): void {
            $body = (array) $event->getRequest()->getParsedBody();

            if ($body['grant_type'] !== 'refresh_token' && $event->getResources() === []) {
                $event->setResources([self::A]);
            }
        });

        $codeResponse = $this->requestToken($server, $this->codeExchange($this->authorize($server, [])));
        $passwordResponse = $this->requestToken($server, ['grant_type' => 'password', 'username' => 'u', 'password' => 'p']);

        foreach ([$codeResponse, $passwordResponse] as $response) {
            self::assertSame([self::A], $this->resourcesOf($response));
            self::assertSame([self::A], $this->resourcesOf($this->refresh($server, $response)));
        }
    }

    /**
     * @param array<string, string> $body
     */
    #[TestWith([['grant_type' => 'password', 'username' => 'u', 'password' => 'p']])]
    #[TestWith([['grant_type' => 'urn:ietf:params:oauth:grant-type:device_code', 'device_code' => 'device-code']])]
    public function testResponseTypeThatCannotStoreTheResourcesFails(array $body): void
    {
        $responseType = new class () extends AbstractResponseType {
            public function generateHttpResponse(ResponseInterface $response): ResponseInterface
            {
                return $response;
            }
        };
        $server = $this->createServer($responseType);

        $server->respondToAccessTokenRequest($this->tokenRequest($body), new Response());
        self::assertSame(1, $this->persistedAccessTokens);

        try {
            $server->respondToAccessTokenRequest($this->tokenRequest($body + ['resource' => self::A]), new Response());
            self::fail('The restriction was dropped');
        } catch (LogicException) {
            self::assertSame(1, $this->persistedAccessTokens);
        }
    }

    public function testRefreshTokenIsNotWiderThanTheAccessTokenOfACustomGrant(): void
    {
        $client = new ClientEntity();
        $client->setIdentifier('foo');

        $accessToken = new ResourceRestrictedAccessTokenEntity();
        $accessToken->setIdentifier('at');
        $accessToken->setClient($client);
        $accessToken->setExpiryDateTime(new DateTimeImmutable('+1 hour'));
        $accessToken->setPrivateKey(new CryptKey('file://' . __DIR__ . '/../Stubs/private.key'));
        $accessToken->setResources([self::A]);

        $refreshToken = new RefreshTokenEntity();
        $refreshToken->setIdentifier('rt');
        $refreshToken->setAccessToken($accessToken);
        $refreshToken->setExpiryDateTime(new DateTimeImmutable('+1 hour'));

        $responseType = new BearerTokenResponse();
        $responseType->setEncryptionKey($this->crypt->getKey());
        $responseType->setAccessToken($accessToken);
        $responseType->setRefreshToken($refreshToken);

        $response = json_decode((string) $responseType->generateHttpResponse(new Response())->getBody(), true);

        self::assertSame([self::A], $this->refreshTokenPayload($response)['resources'] ?? null);
    }

    public function testImplicitGrant(): void
    {
        $server = $this->createServer();
        $authRequest = $server->validateAuthorizationRequest($this->authorizationRequest('token', [self::A, self::B]));
        self::assertInstanceOf(AuthorizationRequest::class, $authRequest);
        self::assertSame([self::A, self::B], $authRequest->getResources());

        $authRequest->setUser(new UserEntity());
        $authRequest->setAuthorizationApproved(true);
        $location = $server->completeAuthorizationRequest($authRequest, new Response())->getHeaderLine('Location');
        parse_str((string) parse_url($location, PHP_URL_FRAGMENT), $response);

        self::assertSame([self::A, self::B], $this->resourcesOf($response));
    }

    #[TestWith(['code', RequestEvent::AUTHORIZATION_RESOURCES_RESOLVING, false])]
    #[TestWith(['token', RequestEvent::ACCESS_TOKEN_RESOURCES_RESOLVING, true])]
    public function testListenerCanDenyAuthorizationRequest(string $responseType, string $eventName, bool $useFragment): void
    {
        $server = $this->createServer();
        $this->listen($server, static function (RequestAccessTokenResourcesEvent $event): void {
            self::assertSame([self::A], $event->getResources());
            self::assertNull($event->getUserIdentifier());
            $event->denyRequest('Unknown resource');
        }, $eventName);

        try {
            $server->validateAuthorizationRequest($this->authorizationRequest($responseType, [self::A]));
            self::fail('The request was not denied');
        } catch (OAuthServerException $e) {
            $location = $e->generateHttpResponse(new Response(), $useFragment)->getHeaderLine('Location');
        }

        self::assertStringStartsWith(self::REDIRECT_URI . ($useFragment ? '#' : '?'), $location);
        self::assertStringContainsString('state=xyz', $location);
        self::assertStringContainsString('error=invalid_target', $location);
    }

    public function testApplicationCanRefuseBeforeConsent(): void
    {
        $server = $this->createServer();
        $authRequest = $server->validateAuthorizationRequest($this->authorizationRequest('code', [self::A]));
        self::assertInstanceOf(AuthorizationRequest::class, $authRequest);
        self::assertSame([self::A], $authRequest->getResources());

        $exception = OAuthServerException::invalidTarget(
            'Unknown resource',
            $authRequest->getRedirectUri() . '?' . http_build_query(['state' => $authRequest->getState()])
        );

        self::assertStringStartsWith(
            self::REDIRECT_URI . '?state=xyz&error=invalid_target&',
            $exception->generateHttpResponse(new Response())->getHeaderLine('Location')
        );
    }

    /**
     * A grant that builds its own authorization code, like those that add a nonce for OpenID Connect.
     *
     * @param array<string, mixed>|null $resources The `resources` member, or null to do it right
     */
    private function createCustomCodeGrant(?array $resources): AuthCodeGrant
    {
        $authCodes = $this->createMock(AuthCodeRepositoryInterface::class);
        $authCodes->method('getNewAuthCode')->willReturnCallback(static fn () => new AuthCodeEntity());
        $refreshTokens = $this->createMock(RefreshTokenRepositoryInterface::class);

        return new class ($authCodes, $refreshTokens, $resources) extends AuthCodeGrant {
            /**
             * @param array<string, mixed>|null $resources
             */
            public function __construct(
                AuthCodeRepositoryInterface $authCodes,
                RefreshTokenRepositoryInterface $refreshTokens,
                private ?array $resources
            ) {
                parent::__construct($authCodes, $refreshTokens, new DateInterval('PT10M'));
            }

            public function completeAuthorizationRequest(AuthorizationRequestInterface $authorizationRequest): ResponseTypeInterface
            {
                // Other data is none of the business of the library
                $this->encrypt('nonce');
                $this->encrypt('{"nonce":"nonce"}');

                $code = $this->issueAuthCode(
                    new DateInterval('PT10M'),
                    $authorizationRequest->getClient(),
                    '123',
                    $authorizationRequest->getRedirectUri()
                );
                $response = new RedirectResponse();
                $response->setRedirectUri($this->makeRedirectUri((string) $authorizationRequest->getRedirectUri(), [
                    'code' => $this->encrypt(json_encode([
                        'client_id'    => $code->getClient()->getIdentifier(),
                        'redirect_uri' => $code->getRedirectUri(),
                        'auth_code_id' => $code->getIdentifier(),
                        'scopes'       => [],
                        'user_id'      => $code->getUserIdentifier(),
                        'expire_time'  => time() + 600,
                        'nonce'        => 'nonce',
                        ...$this->resources ?? ['resources' => $this->getAuthorizedResources($authorizationRequest)],
                    ], JSON_THROW_ON_ERROR)),
                ]));

                return $response;
            }
        };
    }

    /**
     * @param array<string, mixed> $resources
     */
    #[TestWith([[]])]
    #[TestWith([['resources' => null]])]
    #[TestWith([['resources' => []]])]
    #[TestWith([['resources' => self::A]])]
    #[TestWith([['resources' => [[self::A]]]])]
    #[TestWith([['resources' => [self::A, self::B]]])]
    public function testCustomCodeCannotLoseItsResources(array $resources): void
    {
        $server = $this->createServer();
        $server->enableGrantType($this->createCustomCodeGrant($resources));

        $this->expectException(LogicException::class);
        $this->expectExceptionMessage('getAuthorizedResources()');

        $this->authorize($server, [self::A]);
    }

    public function testCustomCodeKeepsItsResources(): void
    {
        $server = $this->createServer();
        $server->enableGrantType($this->createCustomCodeGrant(null));

        self::assertSame([self::A], $this->resourcesOf(
            $this->requestToken($server, $this->codeExchange($this->authorize($server, [self::A])))
        ));

        // Without resources there is nothing to lose, so older code keeps working
        $server->enableGrantType($this->createCustomCodeGrant([]));

        self::assertNull($this->resourcesOf(
            $this->requestToken($server, $this->codeExchange($this->authorize($server, [])))
        ));
    }

    public function testCustomImplicitGrantCannotLoseTheResources(): void
    {
        $server = $this->createServer();
        $server->enableGrantType(new class (new DateInterval('PT10M')) extends ImplicitGrant {
            public function completeAuthorizationRequest(AuthorizationRequestInterface $authorizationRequest): ResponseTypeInterface
            {
                $accessToken = $this->issueAccessToken(new DateInterval('PT10M'), $authorizationRequest->getClient(), '123');
                $response = new RedirectResponse();
                $response->setRedirectUri($this->makeRedirectUri(
                    (string) $authorizationRequest->getRedirectUri(),
                    ['access_token' => $accessToken->toString()],
                    '#'
                ));

                return $response;
            }
        });
        $complete = function (string $resource) use ($server): mixed {
            $authRequest = $server->validateAuthorizationRequest($this->authorizationRequest('token', $resource));
            $location = $server->completeAuthorizationRequest($authRequest, new Response())->getHeaderLine('Location');
            parse_str((string) parse_url($location, PHP_URL_FRAGMENT), $response);

            return $this->resourcesOf($response);
        };

        self::assertNull($complete(''));

        $this->expectException(LogicException::class);
        $this->expectExceptionMessage('issueResourceRestrictedAccessToken()');

        $complete(self::A);
    }

    public function testCustomResponseCannotLoseTheResources(): void
    {
        $createResponse = static fn (bool $withResources): BearerTokenResponse => new class ($withResources) extends BearerTokenResponse {
            public function __construct(private bool $withResources)
            {
            }

            public function generateHttpResponse(ResponseInterface $response): ResponseInterface
            {
                $response->getBody()->write(json_encode([
                    'access_token'  => $this->accessToken->toString(),
                    'refresh_token' => $this->encrypt(json_encode([
                        'refresh_token_id' => 'a',
                        ...($this->withResources ? ['resources' => $this->getRefreshTokenResources()] : []),
                    ], JSON_THROW_ON_ERROR)),
                ], JSON_THROW_ON_ERROR));

                return $response;
            }
        };
        $body = ['grant_type' => 'password', 'username' => 'u', 'password' => 'p'];

        self::assertNull($this->resourcesOf($this->requestToken($this->createServer($createResponse(false)), $body)));

        $body['resource'] = self::A;
        $response = $this->requestToken($this->createServer($createResponse(true)), $body);
        self::assertSame([self::A], $this->refreshTokenPayload($response)['resources'] ?? null);

        $this->expectException(LogicException::class);
        $this->expectExceptionMessage('getRefreshTokenResources()');

        $this->requestToken($this->createServer($createResponse(false)), $body);
    }

    public function testApplicationCannotAccidentallyLiftTheRestriction(): void
    {
        $authRequest = new AuthorizationRequest();
        $authRequest->setResources([]);
        $authRequest->setResources([self::A, self::B]);
        $authRequest->setResources([1 => self::B]);
        self::assertSame([self::B], $authRequest->getResources());

        $this->expectException(LogicException::class);

        $authRequest->setResources([]);
    }

    public function testDeviceAuthorizationRequestRejectsResource(): void
    {
        $server = $this->createServer();

        $this->expectException(OAuthServerException::class);
        $this->expectExceptionCode(16);

        $server->respondToDeviceAuthorizationRequest($this->tokenRequest(['resource' => self::A]), new Response());
    }

    /**
     * PHP collapses `resource=a&resource=b` to the last value.
     *
     * @return iterable<string, array{string, string|string[], string[]|null}>
     */
    public static function provideRepeatedParameters(): iterable
    {
        $a = 'resource=' . self::A;
        $b = 'resource=' . self::B;

        yield 'repeated' => ["$a&x=y&$b", self::B, [self::A, self::B]];
        yield 'encoded' => ['%72esource=https%3A%2F%2Fa.example.com%2F&' . $b, self::B, [self::A, self::B]];
        yield 'single' => [$b, self::B, [self::B]];
        yield 'brackets' => ["resource[]=$a&resource[]=$b", [self::A, self::B], [self::A, self::B]];
        yield 'last one without value' => ["$a&resource=", '', [self::A]];
        yield 'all without value' => ['resource=&resource', '', null];
        yield 'raw string not available' => ['', self::B, [self::B]];
        yield 'replaced by a middleware' => ["$a&$b", self::C, [self::C]];
        yield 'similar names' => ["my_$a&{$a}&resources=$b", self::A, [self::A]];
    }

    /**
     * @param string|string[] $parsed
     * @param string[]|null   $expected
     */
    #[DataProvider('provideRepeatedParameters')]
    public function testRepeatedParametersInBody(string $raw, string|array $parsed, ?array $expected): void
    {
        $body = (new StreamFactory())->createStream($raw);
        $body->seek(0);
        $request = $this->tokenRequest(['grant_type' => 'client_credentials', 'resource' => $parsed])
            ->withHeader('Content-Type', 'application/x-www-form-urlencoded; charset=UTF-8')
            ->withBody($body);

        $response = $this->createServer()->respondToAccessTokenRequest($request, new Response());

        self::assertSame($expected, $this->resourcesOf((array) json_decode((string) $response->getBody(), true)));
        self::assertSame(0, $body->tell());
    }

    /**
     * Splitting a body of a few megabytes needs more memory than PHP allows by default.
     */
    public function testLargeBodyIsRefused(): void
    {
        $server = $this->createServer();
        $request = fn (int $padding): ServerRequest => $this
            ->tokenRequest(['grant_type' => 'client_credentials', 'resource' => self::A])
            ->withHeader('Content-Type', 'application/x-www-form-urlencoded')
            ->withBody((new StreamFactory())->createStream(str_repeat('&', $padding) . 'resource=' . self::A));

        $length = 262144 - strlen('resource=' . self::A);
        $response = $server->respondToAccessTokenRequest($request($length), new Response());
        self::assertSame([self::A], $this->resourcesOf((array) json_decode((string) $response->getBody(), true)));

        try {
            $server->respondToAccessTokenRequest($request($length + 1), new Response());
            self::fail('The body is too large');
        } catch (OAuthServerException $exception) {
            self::assertSame('invalid_request', $exception->getErrorType());
            self::assertSame(413, $exception->getHttpStatusCode());
            self::assertSame(1, $this->persistedAccessTokens);
        }
    }

    public function testLargeQueryIsRefused(): void
    {
        $uri = (new Uri('https://as.example.com/authorize'))->withQuery(str_repeat('&', 262144) . 'resource=' . self::A);

        $this->expectException(OAuthServerException::class);
        $this->expectExceptionCode(3);

        $this->createServer()->validateAuthorizationRequest($this->authorizationRequest('code', self::A)->withUri($uri));
    }

    /**
     * Reading it would take the body away from the application.
     */
    public function testBodyThatCannotBeRewoundIsNotRead(): void
    {
        $body = $this->createMock(StreamInterface::class);
        $body->method('isReadable')->willReturn(true);
        $body->method('isSeekable')->willReturn(false);
        $body->expects(self::never())->method('read');
        $body->expects(self::never())->method('getContents');
        $body->expects(self::never())->method('__toString');

        $request = $this->tokenRequest(['grant_type' => 'client_credentials', 'resource' => self::B])
            ->withHeader('Content-Type', 'application/x-www-form-urlencoded')
            ->withBody($body);

        $response = $this->createServer()->respondToAccessTokenRequest($request, new Response());

        self::assertSame([self::B], $this->resourcesOf((array) json_decode((string) $response->getBody(), true)));
    }

    public function testBodyOfAnotherContentTypeIsNotParsed(): void
    {
        $request = $this->tokenRequest(['grant_type' => 'client_credentials', 'resource' => self::B])
            ->withHeader('Content-Type', 'text/plain')
            ->withBody((new StreamFactory())->createStream('resource=' . self::A . '&resource=' . self::B));

        $response = $this->createServer()->respondToAccessTokenRequest($request, new Response());

        self::assertSame([self::B], $this->resourcesOf((array) json_decode((string) $response->getBody(), true)));
    }

    /**
     * @param string|string[] $parsed
     * @param string[]|null   $expected
     */
    #[DataProvider('provideRepeatedParameters')]
    public function testRepeatedParametersInQuery(string $raw, string|array $parsed, ?array $expected): void
    {
        $authRequest = $this->createServer()->validateAuthorizationRequest(
            $this->authorizationRequest('code', $parsed)->withUri(new Uri('https://as.example.com/authorize?' . $raw))
        );

        self::assertInstanceOf(AuthorizationRequest::class, $authRequest);
        self::assertSame($expected ?? [], $authRequest->getResources());
    }

    private function createServer(?ResponseTypeInterface $responseType = null): AuthorizationServer
    {
        $client = new ClientEntity();
        $client->setIdentifier('foo');
        $client->setRedirectUri(self::REDIRECT_URI);
        $client->setConfidential();

        $clients = $this->createMock(ClientRepositoryInterface::class);
        $clients->method('getClientEntity')->willReturn($client);
        $clients->method('validateClient')->willReturn(true);

        $accessTokens = $this->createMock(AccessTokenRepositoryInterface::class);
        $accessTokens->method('getNewToken')->willReturnCallback(
            function (ClientEntity $client, array $scopes, ?string $userIdentifier): AccessTokenEntityInterface {
                if ($this->onNewToken !== null) {
                    ($this->onNewToken)();
                }

                $accessToken = new $this->accessTokenClass();
                $accessToken->setClient($client);

                if ($userIdentifier !== null && $userIdentifier !== '') {
                    $accessToken->setUserIdentifier($userIdentifier);
                }

                return $accessToken;
            }
        );
        $accessTokens->method('persistNewAccessToken')->willReturnCallback(function (): void {
            $this->persistedAccessTokens++;
        });
        $accessTokens->method('revokeAccessToken')->willReturnCallback(function (string $id): void {
            $this->revoked[] = $id;
        });

        $scopes = $this->createMock(ScopeRepositoryInterface::class);
        $scopes->method('getScopeEntityByIdentifier')->willReturnCallback(static function (string $id): ScopeEntity {
            self::assertNotSame('', $id);
            $scope = new ScopeEntity();
            $scope->setIdentifier($id);

            return $scope;
        });
        $scopes->method('finalizeScopes')->willReturnArgument(0);

        $refreshTokens = $this->createMock(RefreshTokenRepositoryInterface::class);
        $refreshTokens->method('getNewRefreshToken')->willReturnCallback(static fn () => new RefreshTokenEntity());
        $refreshTokens->method('revokeRefreshToken')->willReturnCallback(function (string $id): void {
            $this->revoked[] = $id;
        });

        $authCodes = $this->createMock(AuthCodeRepositoryInterface::class);
        $authCodes->method('getNewAuthCode')->willReturnCallback(static fn () => new AuthCodeEntity());

        $users = $this->createMock(UserRepositoryInterface::class);
        $users->method('getUserEntityByUserCredentials')->willReturn(new UserEntity());

        $deviceCode = new DeviceCodeEntity();
        $deviceCode->setIdentifier('device-code');
        $deviceCode->setClient($client);
        $deviceCode->setUserIdentifier('123');
        $deviceCode->setUserApproved(true);
        $deviceCode->setExpiryDateTime(new DateTimeImmutable('+1 hour'));
        $deviceCodes = $this->createMock(DeviceCodeRepositoryInterface::class);
        $deviceCodes->method('getDeviceCodeEntityByDeviceCode')->willReturn($deviceCode);

        $key = $this->crypt->getKey();
        self::assertNotNull($key);

        $server = new AuthorizationServer(
            $clients,
            $accessTokens,
            $scopes,
            'file://' . __DIR__ . '/../Stubs/private.key',
            $key,
            $responseType
        );
        $server->enableGrantType(new AuthCodeGrant($authCodes, $refreshTokens, new DateInterval('PT10M')));
        $server->enableGrantType(new ClientCredentialsGrant());
        $server->enableGrantType(new DeviceCodeGrant($deviceCodes, $refreshTokens, new DateInterval('PT10M'), 'https://as.example.com/device'));
        $server->enableGrantType(new ImplicitGrant(new DateInterval('PT10M')));
        $server->enableGrantType(new PasswordGrant($users, $refreshTokens));
        $server->enableGrantType(new RefreshTokenGrant($refreshTokens));

        return $server;
    }

    private function listen(
        AuthorizationServer $server,
        callable $listener,
        string $eventName = RequestEvent::ACCESS_TOKEN_RESOURCES_RESOLVING
    ): void {
        $server->getListenerRegistry()->subscribeTo($eventName, $listener);
    }

    /**
     * @param array<string, mixed> $body
     */
    private function tokenRequest(array $body): ServerRequest
    {
        return (new ServerRequest())->withParsedBody($body + ['client_id' => 'foo', 'client_secret' => 'bar']);
    }

    /**
     * @param array<string, mixed> $body
     *
     * @return array<array-key, mixed>
     */
    private function requestToken(AuthorizationServer $server, array $body): array
    {
        $response = $server->respondToAccessTokenRequest($this->tokenRequest($body), new Response());

        return (array) json_decode((string) $response->getBody(), true);
    }

    /**
     * @param array<array-key, mixed> $previousResponse
     * @param array<string, mixed>    $body
     *
     * @return array<array-key, mixed>
     */
    private function refresh(AuthorizationServer $server, array $previousResponse, array $body = []): array
    {
        return $this->requestToken($server, $body + [
            'grant_type'    => 'refresh_token',
            'refresh_token' => $previousResponse['refresh_token'],
        ]);
    }

    /**
     * @param string|string[] $resource
     */
    private function authorizationRequest(string $responseType, string|array $resource): ServerRequest
    {
        return (new ServerRequest())->withQueryParams([
            'response_type' => $responseType,
            'client_id'     => 'foo',
            'redirect_uri'  => self::REDIRECT_URI,
            'state'         => 'xyz',
            'resource'      => $resource,
        ]);
    }

    /**
     * @param string[] $resources
     */
    private function authorize(AuthorizationServer $server, array $resources): string
    {
        $authRequest = $server->validateAuthorizationRequest($this->authorizationRequest('code', $resources));
        $authRequest->setUser(new UserEntity());
        $authRequest->setAuthorizationApproved(true);
        $location = $server->completeAuthorizationRequest($authRequest, new Response())->getHeaderLine('Location');
        parse_str((string) parse_url($location, PHP_URL_QUERY), $query);
        self::assertIsString($query['code'] ?? null);

        return $query['code'];
    }

    /**
     * @return array<string, string>
     */
    private function codeExchange(string $code): array
    {
        return ['grant_type' => 'authorization_code', 'redirect_uri' => self::REDIRECT_URI, 'code' => $code];
    }

    /**
     * @param array<string, mixed> $payload
     */
    private function encryptedRefreshToken(array $payload): string
    {
        return $this->crypt->doEncrypt(json_encode($payload + [
            'client_id'        => 'foo',
            'refresh_token_id' => 'old-refresh-token',
            'access_token_id'  => 'old-access-token',
            'scopes'           => [],
            'user_id'          => '123',
            'expire_time'      => time() + 3600,
        ], JSON_THROW_ON_ERROR));
    }

    /**
     * @param array<array-key, mixed> $response
     *
     * @return array<array-key, mixed>
     */
    private function refreshTokenPayload(array $response): array
    {
        self::assertIsString($response['refresh_token'] ?? null);

        return (array) json_decode($this->crypt->doDecrypt($response['refresh_token']), true);
    }

    /**
     * @param array<array-key, mixed> $response
     */
    private function resourcesOf(array $response): mixed
    {
        $jwt = $response['access_token'] ?? null;
        self::assertTrue(is_string($jwt) && $jwt !== '');
        $token = (new Parser(new JoseEncoder()))->parse($jwt);
        self::assertInstanceOf(UnencryptedToken::class, $token);
        self::assertSame(['foo'], $token->claims()->get('aud'));

        return $token->claims()->get('resource');
    }

    /**
     * @param array<string, mixed> $body
     */
    private function assertInvalidTarget(AuthorizationServer $server, array $body): OAuthServerException
    {
        $persisted = $this->persistedAccessTokens;

        try {
            $this->requestToken($server, $body);
        } catch (OAuthServerException $e) {
            self::assertSame(16, $e->getCode());
            self::assertSame('invalid_target', $e->getErrorType());
            self::assertSame($persisted, $this->persistedAccessTokens);

            return $e;
        }

        self::fail('The request was accepted');
    }

    public function testSubclassOfAuthorizationRequestMayHavePropertyOfTheSameName(): void
    {
        $authorizationRequest = new class () extends AuthorizationRequest {
            public string $resources = 'own';
        };
        $authorizationRequest->setResources(['https://api.example.com/']);

        self::assertSame('own', $authorizationRequest->resources);
        self::assertSame(['https://api.example.com/'], $authorizationRequest->getResources());
    }
}
