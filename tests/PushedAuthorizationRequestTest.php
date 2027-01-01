<?php

declare(strict_types=1);

namespace LeagueTests;

use Closure;
use DateInterval;
use InvalidArgumentException;
use Laminas\Diactoros\Response;
use Laminas\Diactoros\ServerRequest;
use Laminas\Diactoros\Stream;
use Laminas\Diactoros\Uri;
use League\OAuth2\Server\AuthorizationServer;
use League\OAuth2\Server\Entities\ClientEntityInterface;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\Grant\AuthCodeGrant;
use League\OAuth2\Server\Grant\ClientCredentialsGrant;
use League\OAuth2\Server\Grant\ImplicitGrant;
use League\OAuth2\Server\Repositories\AccessTokenRepositoryInterface;
use League\OAuth2\Server\Repositories\AuthCodeRepositoryInterface;
use League\OAuth2\Server\Repositories\ClientRepositoryInterface;
use League\OAuth2\Server\Repositories\RefreshTokenRepositoryInterface;
use League\OAuth2\Server\Repositories\ScopeRepositoryInterface;
use League\OAuth2\Server\RequestTypes\AuthorizationRequest;
use League\OAuth2\Server\RequestTypes\AuthorizationRequestInterface;
use LeagueTests\Stubs\AccessTokenEntity;
use LeagueTests\Stubs\AuthCodeEntity;
use LeagueTests\Stubs\ClientEntity;
use LeagueTests\Stubs\GrantType;
use LeagueTests\Stubs\PushedAuthorizationRequestClientEntity;
use LeagueTests\Stubs\PushedAuthorizationRequestRepository;
use LeagueTests\Stubs\ScopeEntity;
use LeagueTests\Stubs\StubResponseType;
use LeagueTests\Stubs\UserEntity;
use LogicException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use RuntimeException;

use function array_key_first;
use function array_merge;
use function base64_encode;
use function bin2hex;
use function chmod;
use function http_build_query;
use function json_decode;
use function json_encode;
use function parse_str;
use function parse_url;
use function random_bytes;
use function serialize;
use function str_repeat;
use function strtoupper;
use function time;
use function unserialize;

class PushedAuthorizationRequestTest extends TestCase
{
    private const REDIRECT_URI = 'https://client.example.org/cb';
    private const CODE_CHALLENGE = 'K2-ltc83acc4h0c9w6ESC_rEMTJ3bww-uCHaoeK1t8U';
    private const URN = 'urn:ietf:params:oauth:request_uri:';

    private const CONFIDENTIAL = [
        'response_type' => 'code',
        'client_id' => 'confidential',
        'client_secret' => 'secret',
        'redirect_uri' => self::REDIRECT_URI,
        'scope' => 'basic',
        'state' => 'pushed-state',
    ];

    private const PUBLIC = [
        'response_type' => 'code',
        'client_id' => 'public',
        'redirect_uri' => self::REDIRECT_URI,
        'code_challenge' => self::CODE_CHALLENGE,
        'code_challenge_method' => 'S256',
    ];

    private PushedAuthorizationRequestRepository $repository;

    /**
     * @var array<string, ClientEntityInterface>
     */
    private array $clients = [];

    public function setUp(): void
    {
        chmod(__DIR__ . '/Stubs/private.key', 0600);

        $this->repository = new PushedAuthorizationRequestRepository();

        foreach (['confidential' => true, 'other' => true, 'public' => false] as $id => $confidential) {
            $client = new ClientEntity();
            $client->setIdentifier($id);
            $client->setRedirectUri(self::REDIRECT_URI);

            if ($confidential) {
                $client->setConfidential();
            }

            $this->clients[$id] = $client;
        }
    }

    private function createServer(bool $enable = true, ?DateInterval $ttl = null): AuthorizationServer
    {
        $clientRepository = $this->createMock(ClientRepositoryInterface::class);
        $clientRepository->method('getClientEntity')->willReturnCallback(
            fn (string $id): ?ClientEntityInterface => $this->clients[$id] ?? null
        );
        $clientRepository->method('validateClient')->willReturnCallback(
            static fn (string $id, ?string $secret, ?string $grantType): bool => $secret === 'secret'
                && ($grantType === 'authorization_code' || $grantType === 'implicit')
        );

        $scopeRepository = $this->createMock(ScopeRepositoryInterface::class);
        $scopeRepository->method('getScopeEntityByIdentifier')->willReturnCallback(
            static function (string $id): ?ScopeEntity {
                if ($id === '' || $id === 'unknown') {
                    return null;
                }

                $scope = new ScopeEntity();
                $scope->setIdentifier($id);

                return $scope;
            }
        );
        $scopeRepository->method('finalizeScopes')->willReturnArgument(0);

        $accessTokenRepository = $this->createMock(AccessTokenRepositoryInterface::class);
        $accessTokenRepository->method('getNewToken')->willReturnCallback(
            static function (ClientEntityInterface $client): AccessTokenEntity {
                $token = new AccessTokenEntity();
                $token->setClient($client);

                return $token;
            }
        );

        $server = new AuthorizationServer(
            $clientRepository,
            $accessTokenRepository,
            $scopeRepository,
            'file://' . __DIR__ . '/Stubs/private.key',
            base64_encode(random_bytes(36)),
            new StubResponseType()
        );
        $server->setDefaultScope('basic');
        $server->enableGrantType(new ClientCredentialsGrant());
        $server->enableGrantType($this->createAuthCodeGrant());
        $server->enableGrantType(new ImplicitGrant(new DateInterval('PT1H')));

        if ($enable) {
            $server->enablePushedAuthorizationRequests($this->repository, $ttl);
        }

        return $server;
    }

    private function createAuthCodeGrant(): AuthCodeGrant
    {
        $authCodeRepository = $this->createMock(AuthCodeRepositoryInterface::class);
        $authCodeRepository->method('getNewAuthCode')->willReturnCallback(static fn (): AuthCodeEntity => new AuthCodeEntity());

        return new AuthCodeGrant(
            $authCodeRepository,
            $this->createMock(RefreshTokenRepositoryInterface::class),
            new DateInterval('PT10M')
        );
    }

    /**
     * @param array<array-key, mixed> $parameters
     */
    private function createPushRequest(array $parameters, ?string $body = null): ServerRequestInterface
    {
        $stream = new Stream('php://temp', 'r+');
        $stream->write($body ?? http_build_query($parameters));

        return (new ServerRequest([], [], 'https://as.example.com/par', 'POST', $stream))
            ->withHeader('Content-Type', 'application/x-www-form-urlencoded')
            ->withParsedBody($parameters);
    }

    private function createRawPushRequest(string $body): ServerRequestInterface
    {
        parse_str($body, $parameters);

        return $this->createPushRequest($parameters, $body);
    }

    /**
     * @param array<array-key, mixed> $query
     */
    private function createAuthorizeRequest(array $query): ServerRequestInterface
    {
        return (new ServerRequest([], [], new Uri('https://as.example.com/authorize?' . http_build_query($query)), 'GET'))
            ->withQueryParams($query);
    }

    private function push(AuthorizationServer $server, ServerRequestInterface $request): string
    {
        $response = $server->respondToPushedAuthorizationRequest($request, new Response());

        return $this->decode($response)['request_uri'];
    }

    /**
     * @return array<string, mixed>
     */
    private function decode(ResponseInterface $response): array
    {
        return json_decode((string) $response->getBody(), true);
    }

    private function complete(
        AuthorizationServer $server,
        AuthorizationRequestInterface $authRequest,
        bool $approved = true
    ): ResponseInterface {
        $authRequest->setUser(new UserEntity());
        $authRequest->setAuthorizationApproved($approved);

        return $server->completeAuthorizationRequest($authRequest, new Response());
    }

    /**
     * @param callable(): mixed $callback
     */
    private function catchError(callable $callback, string $errorType, int $status = 400): OAuthServerException
    {
        try {
            $callback();
        } catch (OAuthServerException $exception) {
            self::assertSame($errorType, $exception->getErrorType(), (string) $exception->getHint());
            self::assertSame($status, $exception->getHttpStatusCode());
            self::assertFalse($exception->hasRedirect());

            $response = $exception->generateHttpResponse(new Response());
            self::assertSame($status, $response->getStatusCode());
            self::assertFalse($response->hasHeader('Location'));
            self::assertSame($errorType, $this->decode($response)['error']);

            return $exception;
        }

        self::fail('No exception was thrown');
    }

    public function testPushResponse(): void
    {
        $response = $this->createServer()
            ->respondToPushedAuthorizationRequest($this->createPushRequest(self::CONFIDENTIAL), new Response());

        self::assertSame(201, $response->getStatusCode());
        self::assertSame('application/json', $response->getHeaderLine('Content-Type'));
        self::assertStringContainsString('no-store', $response->getHeaderLine('Cache-Control'));

        $payload = $this->decode($response);
        self::assertSame(['request_uri', 'expires_in'], array_keys($payload));
        self::assertSame(300, $payload['expires_in']);
        self::assertMatchesRegularExpression('/^' . self::URN . '[0-9a-f]{64}$/D', $payload['request_uri']);
        self::assertSame(self::URN . array_key_first($this->repository->payloads), $payload['request_uri']);
    }

    public function testRequestUrisDiffer(): void
    {
        $server = $this->createServer();
        $request = $this->createPushRequest(self::CONFIDENTIAL);

        self::assertNotSame($this->push($server, $request), $this->push($server, $request));
    }

    public function testEntriesAreKeptLongerThanTheRequestUriIsValid(): void
    {
        $server = $this->createServer(true, new DateInterval('PT90S'));
        $response = $server->respondToPushedAuthorizationRequest($this->createPushRequest(self::CONFIDENTIAL), new Response());

        self::assertSame(90, $this->decode($response)['expires_in']);

        foreach ($this->repository->keepUntil as $keepUntil) {
            self::assertEqualsWithDelta(time() + 90 + 3600, $keepUntil->getTimestamp(), 5);
        }
    }

    public function testClientSecretIsNotStored(): void
    {
        $this->push($this->createServer(), $this->createPushRequest(self::CONFIDENTIAL + [
            'client_assertion' => 'the-assertion',
            'client_assertion_type' => 'the-type',
        ]));

        $payload = (string) json_encode($this->repository->payloads);
        self::assertStringNotContainsString('secret', $payload);
        self::assertStringNotContainsString('assertion', $payload);
        self::assertStringNotContainsString('the-type', $payload);
    }

    public function testFullCodeFlow(): void
    {
        $server = $this->createServer();
        $requestUri = $this->push($server, $this->createPushRequest(self::CONFIDENTIAL));

        $authRequest = $server->validateAuthorizationRequest(
            $this->createAuthorizeRequest(['client_id' => 'confidential', 'request_uri' => $requestUri])
        );

        self::assertSame('confidential', $authRequest->getClient()->getIdentifier());
        self::assertSame(self::REDIRECT_URI, $authRequest->getRedirectUri());
        self::assertSame('pushed-state', $authRequest->getState());

        $location = $this->complete($server, $authRequest)->getHeaderLine('Location');
        parse_str((string) parse_url($location, PHP_URL_QUERY), $parameters);

        self::assertStringStartsWith(self::REDIRECT_URI, $location);
        self::assertSame('pushed-state', $parameters['state']);

        $tokenResponse = $server->respondToAccessTokenRequest($this->createPushRequest([
            'grant_type' => 'authorization_code',
            'client_id' => 'confidential',
            'client_secret' => 'secret',
            'redirect_uri' => self::REDIRECT_URI,
            'code' => $parameters['code'],
        ]), new Response());

        self::assertSame(200, $tokenResponse->getStatusCode());
    }

    public function testPublicClientWithPkce(): void
    {
        $server = $this->createServer();
        $requestUri = $this->push($server, $this->createPushRequest(self::PUBLIC));
        $authRequest = $server->validateAuthorizationRequest(
            $this->createAuthorizeRequest(['client_id' => 'public', 'request_uri' => $requestUri])
        );

        self::assertSame(self::CODE_CHALLENGE, $authRequest->getCodeChallenge());
        self::assertSame('S256', $authRequest->getCodeChallengeMethod());
    }

    public function testImplicitGrant(): void
    {
        $server = $this->createServer();
        $requestUri = $this->push(
            $server,
            $this->createPushRequest(array_merge(self::CONFIDENTIAL, ['response_type' => 'token']))
        );
        $authRequest = $server->validateAuthorizationRequest(
            $this->createAuthorizeRequest(['client_id' => 'confidential', 'request_uri' => $requestUri])
        );

        self::assertSame('implicit', $authRequest->getGrantTypeId());
        self::assertStringContainsString('#access_token=', $this->complete($server, $authRequest)->getHeaderLine('Location'));
        self::assertSame([], $this->repository->payloads);
    }

    public function testBasicAuthentication(): void
    {
        $parameters = self::CONFIDENTIAL;
        unset($parameters['client_secret']);
        $request = $this->createPushRequest($parameters);
        $server = $this->createServer();

        $this->push($server, $request->withHeader('Authorization', 'Basic ' . base64_encode('confidential:secret')));

        $exception = $this->catchError(
            fn () => $this->push($server, $request->withHeader('Authorization', 'Basic ' . base64_encode('confidential:wrong'))),
            'invalid_client',
            401
        );
        self::assertSame(
            'Basic realm="OAuth"',
            $exception->generateHttpResponse(new Response())->getHeaderLine('WWW-Authenticate')
        );
    }

    /**
     * @return iterable<string, array{array<string, mixed>, string, 2?: int}>
     */
    public static function invalidPushProvider(): iterable
    {
        yield 'missing secret' => [['client_secret' => null], 'invalid_request'];
        yield 'wrong secret' => [['client_secret' => 'wrong'], 'invalid_client', 401];
        yield 'secret is an array' => [['client_secret' => ['secret']], 'invalid_request'];
        yield 'unknown client' => [['client_id' => 'nobody'], 'invalid_client', 401];
        yield 'missing client_id' => [['client_id' => null], 'invalid_request'];
        yield 'client_id is an array' => [['client_id' => ['confidential']], 'invalid_request'];
        yield 'request_uri' => [['request_uri' => self::URN . 'x'], 'invalid_request'];
        yield 'foreign request_uri' => [['request_uri' => 'https://attacker.example/'], 'invalid_request'];
        yield 'empty request_uri' => [['request_uri' => ''], 'invalid_request'];
        yield 'request_uri is an array' => [['request_uri' => ['x']], 'invalid_request'];
        yield 'request object' => [['request' => 'e30.e30.'], 'invalid_request'];
        yield 'missing response_type' => [['response_type' => null], 'invalid_request'];
        yield 'unknown response_type' => [['response_type' => 'foo'], 'unsupported_response_type'];
        yield 'response_type is an array' => [['response_type' => ['code']], 'unsupported_response_type'];
        yield 'unregistered redirect_uri' => [['redirect_uri' => 'https://attacker.example/'], 'invalid_request'];
        yield 'redirect_uri is an array' => [['redirect_uri' => [self::REDIRECT_URI]], 'invalid_request'];
        yield 'unknown scope' => [['scope' => 'unknown'], 'invalid_scope'];
        yield 'scope is an array' => [['scope' => ['basic']], 'invalid_request'];
        yield 'state is an array' => [['state' => ['a' => ['b' => 'c']]], 'invalid_request'];
        yield 'invalid code_challenge' => [['code_challenge' => 'short'], 'invalid_request'];
        yield 'invalid code_challenge_method' => [
            ['code_challenge' => self::CODE_CHALLENGE, 'code_challenge_method' => 'foo'],
            'invalid_request',
        ];
    }

    /**
     * @param array<string, mixed> $changes
     */
    #[DataProvider('invalidPushProvider')]
    public function testInvalidPush(array $changes, string $errorType, int $status = 400): void
    {
        $parameters = array_filter(
            array_merge(self::CONFIDENTIAL, $changes),
            static fn (mixed $value): bool => $value !== null
        );

        $this->catchError(
            fn () => $this->push($this->createServer(), $this->createPushRequest($parameters)),
            $errorType,
            $status
        );
        self::assertSame([], $this->repository->payloads);
    }

    public function testClientIsAuthenticatedBeforeTheRequestIsChecked(): void
    {
        foreach ([['request_uri' => 'x'], ['response_type' => 'foo'], ['scope' => 'unknown']] as $changes) {
            $this->catchError(
                fn () => $this->push(
                    $this->createServer(),
                    $this->createPushRequest(array_merge(self::CONFIDENTIAL, ['client_secret' => 'wrong'], $changes))
                ),
                'invalid_client',
                401
            );
        }
    }

    /**
     * The grant that is enabled first must not hide the mistake because the client may only use another one.
     */
    public function testErrorsForAClientThatMayNotUseEveryGrant(): void
    {
        $client = new class () extends ClientEntity {
            public function supportsGrantType(string $grantType): bool
            {
                return $grantType === 'implicit';
            }
        };
        $client->setIdentifier('confidential');
        $client->setRedirectUri(self::REDIRECT_URI);
        $client->setConfidential();
        $this->clients['confidential'] = $client;
        $push = fn (array $changes): string => $this->push(
            $this->createServer(),
            $this->createPushRequest(array_merge(self::CONFIDENTIAL, $changes))
        );

        $this->catchError(fn () => $push(['response_type' => 'foo']), 'unsupported_response_type');
        $this->catchError(fn () => $push(['response_type' => '', 'request_uri' => 'x']), 'invalid_request');
        $this->catchError(fn () => $push(['response_type' => 'foo', 'client_secret' => 'wrong']), 'invalid_client', 401);
        $this->catchError(fn () => $push(['response_type' => 'code']), 'unauthorized_client');
        self::assertSame([], $this->repository->payloads);

        $push(['response_type' => 'token']);
        self::assertCount(1, $this->repository->payloads);
    }

    public function testErrorForAClientThatMayNotUseAnyGrant(): void
    {
        $client = new class () extends ClientEntity {
            public function supportsGrantType(string $grantType): bool
            {
                return false;
            }
        };
        $client->setIdentifier('confidential');
        $this->clients['confidential'] = $client;

        $this->catchError(
            fn () => $this->push(
                $this->createServer(),
                $this->createPushRequest(array_merge(self::CONFIDENTIAL, ['response_type' => 'foo']))
            ),
            'unauthorized_client'
        );
    }

    public function testPublicClientNeedsPkce(): void
    {
        $parameters = self::PUBLIC;
        unset($parameters['code_challenge'], $parameters['code_challenge_method']);

        $this->catchError(fn () => $this->push($this->createServer(), $this->createPushRequest($parameters)), 'invalid_request');
    }

    public function testClientIdIsRequiredInTheBody(): void
    {
        $parameters = self::CONFIDENTIAL;
        unset($parameters['client_id']);

        $request = $this->createPushRequest($parameters)
            ->withHeader('Authorization', 'Basic ' . base64_encode('confidential:secret'));

        $this->catchError(fn () => $this->push($this->createServer(), $request), 'invalid_request');
    }

    public function testClientIdMustBeUtf8(): void
    {
        $client = new ClientEntity();
        $client->setIdentifier("\xff");
        $client->setRedirectUri(self::REDIRECT_URI);
        $client->setConfidential();
        $this->clients["\xff"] = $client;

        $this->catchError(
            fn () => $this->push(
                $this->createServer(),
                $this->createPushRequest(array_merge(self::CONFIDENTIAL, ['client_id' => "\xff"]))
            ),
            'invalid_request'
        );
    }

    public function testClientCannotPushForAnotherClient(): void
    {
        // Authenticates the client without looking at the client_id, as with a client assertion or certificate
        $grant = new class (
            $this->createMock(AuthCodeRepositoryInterface::class),
            $this->createMock(RefreshTokenRepositoryInterface::class),
            new DateInterval('PT10M')
        ) extends AuthCodeGrant {
            protected function validateClient(ServerRequestInterface $request): ClientEntityInterface
            {
                return $this->clientRepository->getClientEntity('other') ?? throw new LogicException();
            }
        };
        $server = $this->createServer();
        $server->enableGrantType($grant);

        $this->catchError(
            fn () => $this->push($server, $this->createPushRequest(self::CONFIDENTIAL)),
            'invalid_request'
        );
        self::assertSame([], $this->repository->payloads);
    }

    #[DataProvider('methodProvider')]
    public function testOnlyPostIsAllowed(string $method): void
    {
        $exception = $this->catchError(
            fn () => $this->push($this->createServer(), $this->createPushRequest(self::CONFIDENTIAL)->withMethod($method)),
            'invalid_request',
            405
        );

        self::assertSame('POST', $exception->generateHttpResponse(new Response())->getHeaderLine('Allow'));
    }

    public function testOtherExceptionsWithStatus405AreUnchanged(): void
    {
        $exception = new OAuthServerException('The request method must be GET.', 99, 'invalid_request', 405);

        self::assertFalse($exception->generateHttpResponse(new Response())->hasHeader('Allow'));
    }

    /**
     * @return array<array{string}>
     */
    public static function methodProvider(): array
    {
        return [['GET'], ['PUT'], ['HEAD']];
    }

    public function testParametersInTheUrlOfThePushAreIgnored(): void
    {
        $server = $this->createServer();
        $request = $this->createPushRequest(self::CONFIDENTIAL)
            ->withUri(new Uri('https://as.example.com/par?state=evil&nonce=evil'))
            ->withQueryParams(['state' => 'evil', 'nonce' => 'evil']);
        $requestUri = $this->push($server, $request);

        $resolved = $server->resolvePushedAuthorizationRequest(
            $this->createAuthorizeRequest(['client_id' => 'confidential', 'request_uri' => $requestUri])
        );

        self::assertSame('pushed-state', $resolved->getQueryParams()['state']);
        self::assertArrayNotHasKey('nonce', $resolved->getQueryParams());
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function oversizedProvider(): iterable
    {
        $base = http_build_query(self::CONFIDENTIAL);

        yield 'long value' => [$base . '&x=' . str_repeat('a', 33000)];
        yield 'many parameters' => [$base . str_repeat('&resource=b', 200)];
        yield 'many array elements' => [$base . str_repeat('&resource[]=b', 200)];
    }

    #[DataProvider('oversizedProvider')]
    public function testOversizedRequest(string $body): void
    {
        $request = $this->createRawPushRequest($body);

        $this->catchError(fn () => $this->push($this->createServer(), $request), 'invalid_request', 413);

        if (!str_contains($body, '&resource=b')) {
            // The raw body is not always available
            $withoutBody = $request->withBody(new Stream('php://temp', 'r+'));
            $this->catchError(fn () => $this->push($this->createServer(), $withoutBody), 'invalid_request', 413);
        }
    }

    public function testParametersThatAreNotStoredCountForTheSize(): void
    {
        $request = $this->createPushRequest(self::CONFIDENTIAL + ['client_assertion' => str_repeat('a', 33000)]);

        $this->catchError(fn () => $this->push($this->createServer(), $request), 'invalid_request', 413);
    }

    public function testBodyOfAnotherContentTypeIsNotUsed(): void
    {
        $server = $this->createServer();
        $request = $this->createRawPushRequest(http_build_query(self::CONFIDENTIAL) . '&resource=https://a.example&resource=https://b.example')
            ->withHeader('Content-Type', 'text/plain');
        $resolved = $server->resolvePushedAuthorizationRequest($this->createAuthorizeRequest([
            'client_id' => 'confidential',
            'request_uri' => $this->push($server, $request),
        ]));

        self::assertStringNotContainsString('resource=https%3A%2F%2Fa.example', $resolved->getUri()->getQuery());
        self::assertStringContainsString('resource=https%3A%2F%2Fb.example', $resolved->getUri()->getQuery());
    }

    public function testSpacesAroundTheClientIdAreIgnored(): void
    {
        $server = $this->createServer();
        $requestUri = $this->push(
            $server,
            $this->createPushRequest(array_merge(self::CONFIDENTIAL, ['client_id' => ' confidential ']))
        );

        $authRequest = $server->validateAuthorizationRequest(
            $this->createAuthorizeRequest(['client_id' => 'confidential', 'request_uri' => $requestUri])
        );
        self::assertSame('confidential', $authRequest->getClient()->getIdentifier());
    }

    public function testExtraParametersAreRestoredUnchanged(): void
    {
        $extra = 'resource=https%3A%2F%2Fa.example%2F&resource=https%3A%2F%2Fb.example%2F%3Fx%3D1%262'
            . '&dpop_jkt=0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I&acr_values=https%3A%2F%2Fa.example+https%3A%2F%2Fb.example&max_age=0'
            . '&claims=%7B%22id_token%22%3A%7B%22%C3%A9%22%3Anull%7D%7D&list%5B%5D=1'
            . '&a.b=c&empty=&binary=%FF%00%23&7=seven&space=+x+';
        $server = $this->createServer();
        $requestUri = $this->push($server, $this->createRawPushRequest(http_build_query(self::CONFIDENTIAL) . '&' . $extra));

        $resolved = $server->resolvePushedAuthorizationRequest(
            $this->createAuthorizeRequest(['client_id' => 'confidential', 'request_uri' => $requestUri])
        );

        parse_str($extra, $expected);
        $actual = $resolved->getQueryParams();

        foreach ($expected as $name => $value) {
            self::assertSame($value, $actual[$name]);
        }

        self::assertStringEndsWith($extra, $resolved->getUri()->getQuery());
        self::assertArrayNotHasKey('client_secret', $actual);
        self::assertArrayNotHasKey('request_uri', $actual);
    }

    public function testChangedParsedBodyTakesPrecedence(): void
    {
        $request = $this->createRawPushRequest(http_build_query(self::CONFIDENTIAL) . '&resource=https://a.example&resource=https://b.example&nonce=1');
        $request = $request->withParsedBody(
            array_merge(self::CONFIDENTIAL, ['state' => 'changed', 'resource' => 'https://b.example', 'max_age' => 60, 'nonce' => null])
        );
        $server = $this->createServer();

        $resolved = $server->resolvePushedAuthorizationRequest($this->createAuthorizeRequest([
            'client_id' => 'confidential',
            'request_uri' => $this->push($server, $request),
        ]));

        self::assertSame('changed', $resolved->getQueryParams()['state']);
        self::assertSame('60', $resolved->getQueryParams()['max_age']);
        self::assertArrayNotHasKey('nonce', $resolved->getQueryParams());
        self::assertStringContainsString('resource=https%3A%2F%2Fa.example&resource=https%3A%2F%2Fb.example', $resolved->getUri()->getQuery());
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function repeatedParameterProvider(): iterable
    {
        yield 'redirect_uri' => ['redirect_uri=https%3A%2F%2Fattacker.example%2F'];
        yield 'same value' => ['response_type=code'];
        yield 'without a value' => ['state='];
        yield 'client authentication' => ['client_secret=other'];
        yield 'encoded name' => ['client%5Fid=other'];
        yield 'name that PHP changes' => ['client.id=other'];
        yield 'array' => ['scope%5B%5D=admin'];
        yield 'unknown to the library' => ['audience=a&audience=b'];
        yield 'repeated array' => ['list%5B%5D=a&list%5B%5D=b'];
    }

    #[DataProvider('repeatedParameterProvider')]
    public function testRepeatedParametersAreRefused(string $repeated): void
    {
        $valid = http_build_query(self::CONFIDENTIAL);

        foreach ([$repeated . '&' . $valid, $valid . '&' . $repeated] as $body) {
            // The parsed body of a valid request, to show that the raw one decides
            $request = $this->createPushRequest(self::CONFIDENTIAL, $body);
            $exception = $this->catchError(fn () => $this->push($this->createServer(), $request), 'invalid_request');
            self::assertStringContainsString('must not be repeated', (string) $exception->getHint());
        }

        self::assertSame([], $this->repository->payloads);
    }

    public function testResourceMayBeRepeated(): void
    {
        $server = $this->createServer();

        foreach (['resource=https%3A%2F%2Fa.example&resource=https%3A%2F%2Fb.example', 'resource%5B%5D=https%3A%2F%2Fa.example&resource%5B%5D=https%3A%2F%2Fb.example'] as $resources) {
            // Empty pairs are not parameters
            $body = '&&' . http_build_query(self::CONFIDENTIAL) . '&' . $resources . '&';
            $resolved = $server->resolvePushedAuthorizationRequest($this->createAuthorizeRequest([
                'client_id' => 'confidential',
                'request_uri' => $this->push($server, $this->createRawPushRequest($body)),
            ]));

            self::assertStringEndsWith('&' . $resources, $resolved->getUri()->getQuery());
        }
    }

    public function testBodyPositionIsKept(): void
    {
        $request = $this->createPushRequest(self::CONFIDENTIAL);
        $request->getBody()->seek(3);

        $this->push($this->createServer(), $request);

        self::assertSame(3, $request->getBody()->tell());
    }

    public function testQueryCannotOverrideOrAddParameters(): void
    {
        $server = $this->createServer();
        $requestUri = $this->push($server, $this->createPushRequest(self::CONFIDENTIAL));
        $request = $this->createAuthorizeRequest([
            'client_id' => 'confidential',
            'request_uri' => $requestUri,
            'response_type' => 'token',
            'redirect_uri' => 'https://attacker.example/',
            'scope' => 'admin',
            'state' => 'evil',
            'code_challenge' => self::CODE_CHALLENGE,
            'resource' => 'https://evil.example/',
        ]);
        $authRequest = $server->validateAuthorizationRequest($request);

        self::assertSame('authorization_code', $authRequest->getGrantTypeId());
        self::assertSame(self::REDIRECT_URI, $authRequest->getRedirectUri());
        self::assertSame('pushed-state', $authRequest->getState());
        self::assertSame('basic', $authRequest->getScopes()[0]->getIdentifier());
        self::assertNull($authRequest->getCodeChallenge());

        $resolved = $server->resolvePushedAuthorizationRequest($request);
        self::assertArrayNotHasKey('resource', $resolved->getQueryParams());
        self::assertStringNotContainsString('evil', (string) $resolved->getUri());
    }

    /**
     * @return iterable<string, array{0: mixed, 1?: bool}>
     */
    public static function unusableRequestUriProvider(): iterable
    {
        $reference = bin2hex(random_bytes(32));

        yield 'unknown' => [self::URN . $reference, true];
        yield 'https' => ['https://attacker.example/request.jwt'];
        yield 'http to an internal host' => ['http://169.254.169.254/latest/meta-data'];
        yield 'file' => ['file:///etc/passwd'];
        yield 'other urn' => ['urn:example:' . $reference];
        yield 'short reference' => [self::URN . 'abc'];
        yield 'upper case' => [self::URN . strtoupper($reference) . 'F'];
        yield 'trailing newline' => [self::URN . $reference . "\n"];
        yield 'header injection' => [self::URN . "\r\nX-Evil: 1"];
        yield 'array' => [[self::URN . $reference]];
        yield 'huge' => [self::URN . str_repeat('a', 100000)];
    }

    #[DataProvider('unusableRequestUriProvider')]
    public function testUnusableRequestUri(mixed $requestUri, bool $isLookedUp = false): void
    {
        $server = $this->createServer();
        $this->catchError(
            fn () => $server->validateAuthorizationRequest(
                // A complete request otherwise, to show that there is no fallback to the query
                $this->createAuthorizeRequest(array_merge(self::CONFIDENTIAL, ['request_uri' => $requestUri]))
            ),
            'invalid_request_uri'
        );

        self::assertCount($isLookedUp ? 1 : 0, $this->repository->lookups);
    }

    public function testRequestUriOfAnotherClient(): void
    {
        $server = $this->createServer();
        $requestUri = $this->push($server, $this->createPushRequest(self::CONFIDENTIAL));

        $foreign = $this->catchError(
            fn () => $server->validateAuthorizationRequest(
                $this->createAuthorizeRequest(['client_id' => 'other', 'request_uri' => $requestUri])
            ),
            'invalid_request_uri'
        );
        $unknown = $this->catchError(
            fn () => $server->validateAuthorizationRequest(
                $this->createAuthorizeRequest(['client_id' => 'other', 'request_uri' => self::URN . str_repeat('0', 64)])
            ),
            'invalid_request_uri'
        );

        // Nothing tells that the request URI exists, and it can still be used by its owner
        self::assertSame($unknown->getPayload(), $foreign->getPayload());
        $server->validateAuthorizationRequest(
            $this->createAuthorizeRequest(['client_id' => 'confidential', 'request_uri' => $requestUri])
        );
    }

    /**
     * @return array<array{mixed}>
     */
    public static function invalidClientIdProvider(): array
    {
        return [[null], [''], [['confidential']]];
    }

    #[DataProvider('invalidClientIdProvider')]
    public function testClientIdIsRequiredWithRequestUri(mixed $clientId): void
    {
        $server = $this->createServer();
        $requestUri = $this->push($server, $this->createPushRequest(self::CONFIDENTIAL));

        $this->catchError(
            fn () => $server->validateAuthorizationRequest(
                $this->createAuthorizeRequest(['client_id' => $clientId, 'request_uri' => $requestUri])
                    ->withAttribute('unrelated', 'x')
            ),
            'invalid_request'
        );
    }

    public function testRequestAndRequestUriCannotBeCombined(): void
    {
        $server = $this->createServer();
        $requestUri = $this->push($server, $this->createPushRequest(self::CONFIDENTIAL));

        $this->catchError(
            fn () => $server->validateAuthorizationRequest($this->createAuthorizeRequest(
                ['client_id' => 'confidential', 'request_uri' => $requestUri, 'request' => 'e30.e30.']
            )),
            'invalid_request'
        );
    }

    public function testExpiredRequestUri(): void
    {
        $server = $this->createServer();
        $requestUri = $this->push($server, $this->createPushRequest(self::CONFIDENTIAL));
        $this->changeStoredPayload(['expires_at' => time()]);

        $this->catchError(
            fn () => $server->validateAuthorizationRequest(
                $this->createAuthorizeRequest(['client_id' => 'confidential', 'request_uri' => $requestUri])
            ),
            'invalid_request_uri'
        );
    }

    public function testMalformedStorage(): void
    {
        $server = $this->createServer();
        $requestUri = $this->push($server, $this->createPushRequest(self::CONFIDENTIAL));
        $reference = (string) array_key_first($this->repository->payloads);

        foreach (['', 'null', '"x"', '{}', '{"client_id":"confidential","expires_at":"9999999999","query":""}', '{"cl'] as $payload) {
            $this->repository->payloads[$reference] = $payload;
            $this->catchError(
                fn () => $server->validateAuthorizationRequest(
                    $this->createAuthorizeRequest(['client_id' => 'confidential', 'request_uri' => $requestUri])
                ),
                'server_error',
                500
            );
        }
    }

    /**
     * @param array<string, mixed> $changes
     */
    private function changeStoredPayload(array $changes): void
    {
        foreach ($this->repository->payloads as $reference => $payload) {
            $this->repository->payloads[$reference] = (string) json_encode(array_merge(json_decode($payload, true), $changes));
        }
    }

    public function testPageCanBeReloadedButIsCompletedOnce(): void
    {
        $server = $this->createServer();
        $request = $this->createAuthorizeRequest([
            'client_id' => 'confidential',
            'request_uri' => $this->push($server, $this->createPushRequest(self::CONFIDENTIAL)),
        ]);

        $first = $server->validateAuthorizationRequest($request);
        $second = $server->validateAuthorizationRequest($request);

        self::assertSame(302, $this->complete($server, $first)->getStatusCode());

        // A second tab, a double click and a replay of the link
        $this->catchError(fn () => $this->complete($server, $second), 'invalid_request_uri');
        $this->catchError(fn () => $this->complete($server, $first), 'invalid_request_uri');
        $this->catchError(fn () => $server->validateAuthorizationRequest($request), 'invalid_request_uri');
    }

    public function testDeniedRequestIsUsedUp(): void
    {
        $server = $this->createServer();
        $request = $this->createAuthorizeRequest([
            'client_id' => 'confidential',
            'request_uri' => $this->push($server, $this->createPushRequest(self::CONFIDENTIAL)),
        ]);

        try {
            $this->complete($server, $server->validateAuthorizationRequest($request), false);
            self::fail('No exception was thrown');
        } catch (OAuthServerException $exception) {
            self::assertSame('access_denied', $exception->getErrorType());
            self::assertTrue($exception->hasRedirect());
        }

        $this->catchError(fn () => $server->validateAuthorizationRequest($request), 'invalid_request_uri');
    }

    public function testMistakesOfTheApplicationDoNotUseUpTheRequestUri(): void
    {
        $server = $this->createServer();
        $authRequest = $server->validateAuthorizationRequest($this->createAuthorizeRequest([
            'client_id' => 'confidential',
            'request_uri' => $this->push($server, $this->createPushRequest(self::CONFIDENTIAL)),
        ]));

        try {
            $server->completeAuthorizationRequest($authRequest, new Response());
            self::fail('The user is missing');
        } catch (LogicException) {
            self::assertCount(1, $this->repository->payloads);
        }

        $authRequest->setGrantTypeId('unknown');

        try {
            $this->complete($server, $authRequest);
            self::fail('The grant type is not enabled');
        } catch (LogicException) {
            self::assertCount(1, $this->repository->payloads);
        }

        $authRequest->setGrantTypeId('authorization_code');
        self::assertSame(302, $this->complete($server, $authRequest)->getStatusCode());
        self::assertSame([], $this->repository->payloads);
    }

    public function testRequestUriStaysUsedIfTheGrantFails(): void
    {
        $server = $this->createServer();
        $authRequest = $server->validateAuthorizationRequest($this->createAuthorizeRequest([
            'client_id' => 'confidential',
            'request_uri' => $this->push($server, $this->createPushRequest(self::CONFIDENTIAL)),
        ]));
        $authCodeRepository = $this->createMock(AuthCodeRepositoryInterface::class);
        $authCodeRepository->method('getNewAuthCode')->willThrowException(new RuntimeException('The database is down'));
        $server->enableGrantType(new AuthCodeGrant(
            $authCodeRepository,
            $this->createMock(RefreshTokenRepositoryInterface::class),
            new DateInterval('PT10M')
        ));

        try {
            $this->complete($server, $authRequest);
            self::fail('No exception was thrown');
        } catch (RuntimeException) {
            self::assertSame([], $this->repository->payloads);
        }

        $server->enableGrantType($this->createAuthCodeGrant());
        $this->catchError(fn () => $this->complete($server, $authRequest), 'invalid_request_uri');
    }

    public function testRequestUriSurvivesTheSessionAndMayExpireBeforeCompletion(): void
    {
        $server = $this->createServer();
        $authRequest = $server->validateAuthorizationRequest($this->createAuthorizeRequest([
            'client_id' => 'confidential',
            'request_uri' => $this->push($server, $this->createPushRequest(self::CONFIDENTIAL)),
        ]));
        $session = serialize($authRequest);
        $this->changeStoredPayload(['expires_at' => time() - 60]);

        $restored = unserialize($session);
        self::assertInstanceOf(AuthorizationRequest::class, $restored);
        self::assertSame(302, $this->complete($server, $restored)->getStatusCode());
        self::assertSame([], $this->repository->payloads);

        $replayed = unserialize($session);
        self::assertInstanceOf(AuthorizationRequest::class, $replayed);
        $this->catchError(fn () => $this->complete($server, $replayed), 'invalid_request_uri');
    }

    public function testRequestMustBeCompletedWithinAnHourAfterTheExpiry(): void
    {
        $server = $this->createServer();
        $request = $this->createPushRequest(self::CONFIDENTIAL);
        $validate = fn (): AuthorizationRequestInterface => $server->validateAuthorizationRequest(
            $this->createAuthorizeRequest(['client_id' => 'confidential', 'request_uri' => $this->push($server, $request)])
        );

        $authRequest = $validate();
        $this->changeStoredPayload(['expires_at' => time() - 3600 + 30]);
        self::assertSame(302, $this->complete($server, $authRequest)->getStatusCode());

        // The repository did not delete it
        $authRequest = $validate();
        $this->changeStoredPayload(['expires_at' => time() - 3600]);
        $this->catchError(fn () => $this->complete($server, $authRequest), 'invalid_request_uri');
    }

    public function testMalformedStorageIsFoundOnCompletion(): void
    {
        $server = $this->createServer();
        $authRequest = $server->validateAuthorizationRequest($this->createAuthorizeRequest([
            'client_id' => 'confidential',
            'request_uri' => $this->push($server, $this->createPushRequest(self::CONFIDENTIAL)),
        ]));
        $this->changeStoredPayload(['expires_at' => null]);

        $this->catchError(fn () => $this->complete($server, $authRequest), 'server_error', 500);
    }

    public function testResolvedRequestStaysSingleUse(): void
    {
        $server = $this->createServer();
        $server->requirePushedAuthorizationRequests();
        $resolved = $server->resolvePushedAuthorizationRequest($this->createAuthorizeRequest([
            'client_id' => 'confidential',
            'request_uri' => $this->push($server, $this->createPushRequest(self::CONFIDENTIAL)),
        ]));

        self::assertSame($resolved, $server->resolvePushedAuthorizationRequest($resolved));
        $this->complete($server, $server->validateAuthorizationRequest($resolved));
        self::assertSame([], $this->repository->payloads);

        $authRequest = $server->validateAuthorizationRequest($resolved);
        $this->catchError(fn () => $this->complete($server, $authRequest), 'invalid_request_uri');
    }

    public function testClientPolicyIsCheckedAgain(): void
    {
        $server = $this->createServer();
        $requestUri = $this->push($server, $this->createPushRequest(self::CONFIDENTIAL));

        $client = new ClientEntity();
        $client->setIdentifier('confidential');
        $client->setRedirectUri('https://client.example.org/new');
        $client->setConfidential();
        $this->clients['confidential'] = $client;

        $this->catchError(
            fn () => $server->validateAuthorizationRequest(
                $this->createAuthorizeRequest(['client_id' => 'confidential', 'request_uri' => $requestUri])
            ),
            'invalid_client',
            401
        );
    }

    public function testRequiredForAllClients(): void
    {
        $server = $this->createServer();
        self::assertFalse($server->requiresPushedAuthorizationRequests());

        $direct = $this->createAuthorizeRequest(self::CONFIDENTIAL);
        $authRequest = $server->validateAuthorizationRequest($direct);

        $server->requirePushedAuthorizationRequests();
        self::assertTrue($server->requiresPushedAuthorizationRequests());

        $this->catchError(fn () => $server->validateAuthorizationRequest($direct), 'invalid_request');
        $this->catchError(
            fn () => $server->validateAuthorizationRequest($this->createAuthorizeRequest(self::CONFIDENTIAL + ['request_uri' => ''])),
            'invalid_request'
        );
        $this->catchError(fn () => $this->complete($server, $authRequest), 'invalid_request');

        $authRequest = $server->validateAuthorizationRequest($this->createAuthorizeRequest([
            'client_id' => 'confidential',
            'request_uri' => $this->push($server, $this->createPushRequest(self::CONFIDENTIAL)),
        ]));
        self::assertSame(302, $this->complete($server, $authRequest)->getStatusCode());
    }

    /**
     * @return array<string, array{bool}>
     */
    public static function enabledProvider(): array
    {
        return ['enabled' => [true], 'not enabled' => [false]];
    }

    #[DataProvider('enabledProvider')]
    public function testRequiredForOneClient(bool $enabled): void
    {
        $server = $this->createServer($enabled);
        $direct = $this->createAuthorizeRequest(self::CONFIDENTIAL);
        $client = new PushedAuthorizationRequestClientEntity(false);
        $client->setIdentifier('confidential');
        $client->setRedirectUri(self::REDIRECT_URI);
        $client->setConfidential();
        $this->clients['confidential'] = $client;

        $authRequest = $server->validateAuthorizationRequest($direct);
        self::assertSame($client, $authRequest->getClient());

        $client = new PushedAuthorizationRequestClientEntity();
        $client->setIdentifier('confidential');
        $client->setRedirectUri(self::REDIRECT_URI);
        $client->setConfidential();
        $this->clients['confidential'] = $client;

        $this->catchError(fn () => $server->validateAuthorizationRequest($direct), 'invalid_request');
        $authRequest->setClient($client);
        $this->catchError(fn () => $this->complete($server, $authRequest), 'invalid_request');

        // Other clients are not affected
        $server->validateAuthorizationRequest($this->createAuthorizeRequest(self::PUBLIC));
    }

    public function testRequirementOfAClientThatACustomGrantDoesNotSet(): void
    {
        $authorizationRequest = new AuthorizationRequest();
        $server = $this->createServer();
        $server->enableGrantType($this->createGrantThatValidates(static fn () => $authorizationRequest));

        self::assertSame(
            $authorizationRequest,
            $server->validateAuthorizationRequest($this->createAuthorizeRequest(self::CONFIDENTIAL))
        );
    }

    /**
     * @param Closure(): AuthorizationRequestInterface $validate
     */
    private function createGrantThatValidates(Closure $validate): AuthCodeGrant
    {
        $grant = $this->getMockBuilder(AuthCodeGrant::class)
            ->disableOriginalConstructor()
            ->onlyMethods(['validateAuthorizationRequest'])
            ->getMock();
        $grant->method('validateAuthorizationRequest')->willReturnCallback($validate);

        return $grant;
    }

    public function testNothingChangesWhenNotEnabled(): void
    {
        $server = $this->createServer(false);
        self::assertFalse($server->supportsPushedAuthorizationRequests());

        $request = $this->createAuthorizeRequest(self::CONFIDENTIAL + ['request_uri' => 'https://client.example.org/r']);
        self::assertSame($request, $server->resolvePushedAuthorizationRequest($request));

        $authRequest = $server->validateAuthorizationRequest($request);
        self::assertInstanceOf(AuthorizationRequest::class, $authRequest);
        self::assertNull($authRequest->getPushedRequestUri());
        self::assertSame(302, $this->complete($server, $authRequest)->getStatusCode());
    }

    public function testPushWhenNotEnabled(): void
    {
        $this->expectException(LogicException::class);
        $this->push($this->createServer(false), $this->createPushRequest(self::CONFIDENTIAL));
    }

    public function testCompletionOnAServerWhereItIsNotEnabled(): void
    {
        $server = $this->createServer();
        $authRequest = $server->validateAuthorizationRequest($this->createAuthorizeRequest([
            'client_id' => 'confidential',
            'request_uri' => $this->push($server, $this->createPushRequest(self::CONFIDENTIAL)),
        ]));

        $this->expectException(LogicException::class);
        $this->complete($this->createServer(false), $authRequest);
    }

    public function testAuthorizationRequestHasToCarryTheRequestUri(): void
    {
        $server = $this->createServer();
        $authorizationRequest = $this->createMock(AuthorizationRequestInterface::class);
        $server->enableGrantType($this->createGrantThatValidates(static fn () => $authorizationRequest));

        try {
            $this->push($server, $this->createPushRequest(self::CONFIDENTIAL));
            self::fail('No exception was thrown');
        } catch (LogicException) {
            self::assertSame([], $this->repository->payloads);
        }
    }

    public function testGrantsWithoutSupportAreNotUsed(): void
    {
        $server = new AuthorizationServer(
            $this->createMock(ClientRepositoryInterface::class),
            $this->createMock(AccessTokenRepositoryInterface::class),
            $this->createMock(ScopeRepositoryInterface::class),
            'file://' . __DIR__ . '/Stubs/private.key',
            'key'
        );
        $server->enableGrantType(new GrantType());
        $server->enablePushedAuthorizationRequests($this->repository);

        $this->expectException(LogicException::class);
        $this->push($server, $this->createPushRequest(self::CONFIDENTIAL));
    }

    public function testLifetimeMustBePositive(): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->createServer(true, new DateInterval('PT0S'));
    }

    public function testErrorsKeepTheirDetailsWithoutTheRedirect(): void
    {
        $exception = $this->catchError(
            fn () => $this->push(
                $this->createServer(),
                $this->createPushRequest(array_merge(self::CONFIDENTIAL, ['scope' => 'unknown']))
            ),
            'invalid_scope'
        );

        self::assertSame(5, $exception->getCode());
        self::assertSame('Check the `unknown` scope', $exception->getHint());
        self::assertInstanceOf(OAuthServerException::class, $exception->getPrevious());
        self::assertTrue($exception->getPrevious()->hasRedirect());
    }

    public function testChangedPayloadOfAnErrorIsKept(): void
    {
        $error = OAuthServerException::accessDenied(null, self::REDIRECT_URI);
        $error->setPayload(['error' => 'access_denied', 'error_uri' => 'https://as.example.com/errors/1']);
        $server = $this->createServer();
        $server->enableGrantType($this->createGrantThatValidates(static fn () => throw $error));

        $exception = $this->catchError(
            fn () => $this->push($server, $this->createPushRequest(self::CONFIDENTIAL)),
            'access_denied',
            401
        );

        self::assertSame($error->getPayload(), $exception->getPayload());
    }

    public function testSubclassOfAuthorizationRequestMayHavePropertyOfTheSameName(): void
    {
        $authorizationRequest = new class () extends AuthorizationRequest {
            public int $pushedRequestUri = 1;
        };
        $authorizationRequest->setPushedRequestUri('urn:example:request');

        self::assertSame(1, $authorizationRequest->pushedRequestUri);
        self::assertSame('urn:example:request', $authorizationRequest->getPushedRequestUri());
    }
}
