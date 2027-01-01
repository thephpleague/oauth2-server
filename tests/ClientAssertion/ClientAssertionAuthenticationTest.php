<?php

declare(strict_types=1);

namespace LeagueTests\ClientAssertion;

use DateInterval;
use DateTimeImmutable;
use Laminas\Diactoros\Response;
use Laminas\Diactoros\ServerRequest;
use League\OAuth2\Server\AuthorizationServer;
use League\OAuth2\Server\AuthorizationValidators\BearerTokenValidator;
use League\OAuth2\Server\ClientAssertion\ClientAssertionValidator;
use League\OAuth2\Server\CryptKey;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\Grant\AbstractGrant;
use League\OAuth2\Server\Grant\AuthCodeGrant;
use League\OAuth2\Server\Grant\ClientCredentialsGrant;
use League\OAuth2\Server\Grant\DeviceCodeGrant;
use League\OAuth2\Server\Grant\GrantTypeInterface;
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
use League\OAuth2\Server\ResponseTypes\ResponseTypeInterface;
use LeagueTests\Stubs\AccessTokenEntity;
use LeagueTests\Stubs\AuthCodeEntity;
use LeagueTests\Stubs\ClientAssertionClientEntity;
use LeagueTests\Stubs\ClientAssertionRepository;
use LeagueTests\Stubs\ClientEntity;
use LeagueTests\Stubs\DeviceCodeEntity;
use LeagueTests\Stubs\DPoPKey;
use LeagueTests\Stubs\RefreshTokenEntity;
use LeagueTests\Stubs\ScopeEntity;
use LeagueTests\Stubs\UserEntity;
use LogicException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use RuntimeException;

use function array_replace;
use function base64_encode;
use function json_decode;
use function json_encode;
use function parse_str;
use function parse_url;
use function str_repeat;
use function time;

use const JSON_THROW_ON_ERROR;
use const PHP_URL_QUERY;

class ClientAssertionAuthenticationTest extends TestCase
{
    private const ISSUER = 'https://as.example';
    private const DEVICE_AUTHORIZATION = 'device_authorization';
    private const DEVICE_CODE = 'urn:ietf:params:oauth:grant-type:device_code';
    private const ENDPOINTS = [
        'authorization_code', 'client_credentials', 'password', 'refresh_token', self::DEVICE_CODE, self::DEVICE_AUTHORIZATION,
    ];

    private static DPoPKey $key;

    private ClientAssertionRepository $assertionRepository;

    private ?DeviceCodeEntity $deviceCode = null;

    private int $events = 0;

    private int $issuedTokens = 0;

    /**
     * @var list<string>
     */
    private array $checkedSecrets = [];

    public static function setUpBeforeClass(): void
    {
        self::$key = new DPoPKey('ES256');
    }

    protected function setUp(): void
    {
        $this->assertionRepository = new ClientAssertionRepository();
    }

    public function testAllGrants(): void
    {
        $server = $this->createServer();

        self::assertSame('Bearer', $this->send($server, 'client_credentials', $this->withAssertion())['token_type']);
        self::assertSame('Bearer', $this->send($server, 'client_credentials', $this->withAssertion(['client_id' => 'keys']))['token_type']);
        self::assertSame('Bearer', $this->send($server, 'password', $this->withAssertion(['username' => 'a', 'password' => 'b']))['token_type']);

        $authorizationRequest = $server->validateAuthorizationRequest(
            (new ServerRequest())->withQueryParams(['response_type' => 'code', 'client_id' => 'keys'])
        );
        $authorizationRequest->setUser(new UserEntity());
        $authorizationRequest->setAuthorizationApproved(true);
        $location = $server->completeAuthorizationRequest($authorizationRequest, new Response())->getHeaderLine('Location');
        parse_str((string) parse_url($location, PHP_URL_QUERY), $query);

        $tokens = $this->send($server, 'authorization_code', $this->withAssertion(['code' => $query['code']]));
        $this->send($server, 'refresh_token', $this->withAssertion(['refresh_token' => $tokens['refresh_token']]));

        $deviceCode = $this->send($server, self::DEVICE_AUTHORIZATION, $this->withAssertion())['device_code'];
        $server->completeDeviceAuthorizationRequest($deviceCode, 'user', true);
        $this->send($server, self::DEVICE_CODE, $this->withAssertion(['device_code' => $deviceCode]));

        self::assertSame(6, $this->issuedTokens);
        self::assertCount(7, $this->assertionRepository->claimed);
        self::assertSame([], $this->checkedSecrets);
        self::assertSame(0, $this->events);
    }

    /**
     * @return iterable<string, array{string, array<string, mixed>, array<non-empty-string, string>, string}>
     */
    public static function refusedProvider(): iterable
    {
        $type = ['client_assertion_type' => ClientAssertionValidator::ASSERTION_TYPE];
        $valid = $type + ['client_assertion' => 'valid'];
        $basic = static fn (string $client, string $secret = 'secret'): array => [
            'Authorization' => 'Basic ' . base64_encode($client . ':' . $secret),
        ];

        $required = 'The client has to authenticate with a client assertion';
        $twoMethods = 'Use only one client authentication method';
        $wrongType = 'The `client_assertion_type` is missing or not supported';
        $twoClients = 'The `client_id` and the client assertion name different clients';
        $malformed = 'The client assertion is not a signed JWT, or it is too long';

        $requests = [
            // Downgrades
            'nothing but client_id'        => [['client_id' => 'keys'], [], $required],
            'secret'                       => [['client_id' => 'keys', 'client_secret' => 'secret'], [], $required],
            'Basic'                        => [['client_id' => 'keys'], $basic('keys'), $required],
            'secret, no keys left'         => [['client_id' => 'no-keys', 'client_secret' => 'secret'], [], $required],
            'not confidential, nothing'    => [['client_id' => 'public-with-keys'], [], $required],
            'assertion without a value'    => [['client_id' => 'keys', 'client_secret' => 'secret', 'client_assertion' => '', 'client_assertion_type' => ''], [], $required],
            // More than one method
            'and secret'                   => [$valid + ['client_secret' => 'secret'], [], $twoMethods],
            'and array as secret'          => [$valid + ['client_secret' => ['secret']], [], $twoMethods],
            'and Basic'                    => [$valid, $basic('keys'), $twoMethods],
            'and Basic of other client'    => [$valid, $basic('secret'), $twoMethods],
            'and Basic without password'   => [$valid, $basic('keys', ''), $twoMethods],
            'and unusable Basic'           => [$valid, ['Authorization' => 'basic ||'], $twoMethods],
            'and empty Basic'              => [$valid, ['Authorization' => 'Basic'], $twoMethods],
            'and Basic in a list'          => [$valid, ['Authorization' => 'Bearer a, Basic b'], $twoMethods],
            // Unusable assertions are not ignored, even if the rest of the request would do
            'only the type'                => [$type + ['client_id' => 'keys'], [], $malformed],
            'type and secret'              => [$type + ['client_id' => 'secret', 'client_secret' => 'secret'], [], $twoMethods],
            'type, public client'          => [$type + ['client_id' => 'public'], [], $malformed],
            'no type'                      => [['client_assertion' => 'valid'], [], $wrongType],
            'no type, public client'       => [['client_assertion' => 'valid', 'client_id' => 'public'], [], $wrongType],
            'type of SAML assertions'      => [['client_assertion' => 'valid', 'client_assertion_type' => 'urn:ietf:params:oauth:client-assertion-type:saml2-bearer'], [], $wrongType],
            'type in upper case'           => [['client_assertion' => 'valid', 'client_assertion_type' => 'URN:ietf:params:oauth:client-assertion-type:jwt-bearer'], [], $wrongType],
            'array as type'                => [['client_assertion' => 'valid', 'client_assertion_type' => [ClientAssertionValidator::ASSERTION_TYPE]], [], $wrongType],
            'array as assertion'           => [$type + ['client_assertion' => ['valid']], [], 'The `client_assertion` must be a string'],
            'false as assertion'           => [$type + ['client_assertion' => false], [], 'The `client_assertion` must be a string'],
            'blank assertion'              => [$type + ['client_assertion' => ' ', 'client_id' => 'public'], [], $malformed],
            'garbage, public client'       => [$type + ['client_assertion' => 'x', 'client_id' => 'public'], [], $malformed],
            'oversized assertion'          => [$type + ['client_assertion' => str_repeat('a', 100000)], [], $malformed],
            'invalid signature'            => [$type + ['client_assertion' => 'foreign'], [], 'The signature of the client assertion is invalid'],
            // Mix-up
            'other client_id'              => [$valid + ['client_id' => 'other-keys'], [], $twoClients],
            'client_id of public client'   => [$valid + ['client_id' => 'public'], [], $twoClients],
            'client_id in other case'      => [$valid + ['client_id' => 'KEYS'], [], $twoClients],
            'array as client_id'           => [$valid + ['client_id' => ['keys']], [], $twoClients],
            'signed by another client'     => [$type + ['client_assertion' => 'other-keys'], [], 'The signature of the client assertion is invalid'],
            'client without keys'          => [$type + ['client_assertion' => 'no-keys'], [], 'The signature of the client assertion is invalid'],
            'public client'                => [$type + ['client_assertion' => 'public'], [], 'The client is not registered for client assertions'],
            'client with a secret'         => [$type + ['client_assertion' => 'secret'], [], 'The client is not registered for client assertions'],
        ];

        foreach ($requests as $name => [$body, $headers, $reason]) {
            // The checks are the same everywhere, so only the downgrades and one of each other kind are sent to all
            $endpoints = $reason === $required || $name === 'and Basic' || $name === 'garbage, public client' || $name === 'invalid signature'
                ? self::ENDPOINTS
                : ['client_credentials'];

            foreach ($endpoints as $endpoint) {
                yield $name . ', ' . $endpoint => [$endpoint, $body, $headers, $reason];
            }
        }
    }

    /**
     * @param array<string, mixed>            $body
     * @param array<non-empty-string, string> $headers
     */
    #[DataProvider('refusedProvider')]
    public function testRefuses(string $endpoint, array $body, array $headers, string $expectedReason): void
    {
        $exception = $this->assertRefused($this->createServer(), $endpoint, self::insertAssertion($body), $headers);

        self::assertSame($expectedReason, $exception->getPrevious()?->getMessage());
        self::assertSame(
            isset($headers['Authorization']),
            $exception->generateHttpResponse(new Response())->hasHeader('WWW-Authenticate')
        );
    }

    public function testUnknownClientIsReportedOnce(): void
    {
        $exception = $this->assertRefused(
            $this->createServer(),
            'client_credentials',
            self::insertAssertion($this->withAssertion(['client_assertion' => 'unknown']))
        );

        self::assertSame('The client in the client assertion does not exist', $exception->getPrevious()?->getMessage());
    }

    /**
     * Ignoring the assertion would let a client think that it has been authenticated.
     */
    #[DataProvider('endpointProvider')]
    public function testRefusesAssertionsWithoutValidator(string $endpoint): void
    {
        $server = $this->createServer(false);

        foreach (['keys', 'public', 'secret'] as $clientId) {
            $exception = $this->assertRefused($server, $endpoint, $this->withAssertion(['client_id' => $clientId]));
            self::assertSame('Client assertions are not supported', $exception->getPrevious()?->getMessage());
        }

        $this->assertRefused($server, $endpoint, ['client_id' => 'public', 'client_assertion' => 'x']);
        $this->assertRefused($server, $endpoint, ['client_id' => 'public', 'client_assertion_type' => 'x']);

        // A client that is registered for assertions cannot use anything else just because the feature is off
        $this->assertRefused($server, $endpoint, ['client_id' => 'keys']);
        $this->assertRefused($server, $endpoint, ['client_id' => 'keys', 'client_secret' => 'secret']);
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function endpointProvider(): iterable
    {
        foreach (self::ENDPOINTS as $endpoint) {
            yield $endpoint => [$endpoint];
        }
    }

    public function testOtherClientsAreNotAffected(): void
    {
        foreach ([true, false] as $isEnabled) {
            $server = $this->createServer($isEnabled);

            $this->send($server, 'client_credentials', ['client_id' => 'secret', 'client_secret' => 'secret']);
            $this->send($server, 'client_credentials', ['client_id' => 'secret', 'client_secret' => 'secret', 'client_assertion' => '', 'client_assertion_type' => null]);
            // Implements the interface, but is registered for another method
            $this->send($server, 'client_credentials', ['client_id' => 'null-keys', 'client_secret' => 'secret']);
            $this->send($server, self::DEVICE_AUTHORIZATION, ['client_id' => 'public']);
            $this->send($server, 'password', ['client_id' => 'public', 'username' => 'a', 'password' => 'b']);
        }

        self::assertSame(8, $this->issuedTokens);
        self::assertSame(0, $this->events);
        self::assertSame([], $this->assertionRepository->claimed);
    }

    public function testOtherAuthorizationSchemesAreNoClientAuthentication(): void
    {
        $this->send($this->createServer(), 'client_credentials', $this->withAssertion(), ['Authorization' => 'Bearer gateway']);

        self::assertSame(1, $this->issuedTokens);
    }

    public function testAssertionCannotBeReplayedAtAnotherEndpoint(): void
    {
        $server = $this->createServer();
        $request = $this->withAssertion();

        $this->send($server, self::DEVICE_AUTHORIZATION, $request);
        $exception = $this->assertRefused($server, 'client_credentials', $request);

        self::assertSame('The client assertion has been used before', $exception->getPrevious()?->getMessage());
    }

    /**
     * Anyone can name a client in an assertion, and must not learn anything about it.
     */
    #[DataProvider('endpointProvider')]
    public function testClientsCannotBeProbed(string $endpoint): void
    {
        $server = $this->createServer();
        $responses = [];

        foreach (['keys', 'no-keys', 'no-grants', 'public', 'secret', 'unknown'] as $clientId) {
            $exception = $this->assertRefused($server, $endpoint, $this->withAssertion([
                'client_id' => $clientId,
                'client_assertion' => self::createAssertion($clientId, new DPoPKey('ES256')),
            ]));
            $response = $exception->generateHttpResponse(new Response());
            $responses[$clientId] = [$response->getStatusCode(), $response->getHeaders(), (string) $response->getBody()];
        }

        foreach (['keys', 'secret', 'unknown'] as $clientId) {
            $this->events = 0;
            $exception = $this->catchException($this->createServer(), 'client_credentials', ['client_id' => $clientId, 'client_secret' => 'wrong']);
            $response = $exception->generateHttpResponse(new Response());
            $responses[$clientId . ', wrong secret'] = [$response->getStatusCode(), $response->getHeaders(), (string) $response->getBody()];
        }

        foreach ($responses as $clientId => $response) {
            self::assertSame($responses['unknown'], $response, $clientId);
        }
    }

    /**
     * Grants that existed before client assertions may check the secret themselves.
     */
    public function testGrantThatDoesNotCallValidateClientRefusesDowngrades(): void
    {
        $server = $this->createServer();
        $server->enableGrantType(new class () extends AbstractGrant {
            public function getIdentifier(): string
            {
                return 'custom';
            }

            public function respondToAccessTokenRequest(
                ServerRequestInterface $request,
                ResponseTypeInterface $responseType,
                DateInterval $accessTokenTTL
            ): ResponseTypeInterface {
                [$clientId, $clientSecret] = $this->getClientCredentials($request);
                $client = $this->getClientEntityOrFail($clientId, $request);

                if (!$this->clientRepository->validateClient($clientId, $clientSecret, $this->getIdentifier())) {
                    throw OAuthServerException::invalidClient($request);
                }

                $responseType->setAccessToken($this->issueAccessToken($accessTokenTTL, $client, null));

                return $responseType;
            }
        });

        $secret = ['client_id' => 'keys', 'client_secret' => 'secret'];
        $exception = $this->assertRefused($server, 'custom', $secret);
        self::assertSame(
            'The client has to authenticate with a client assertion',
            $exception->getPrevious()?->getMessage()
        );
        // The grant does not look at the assertion, so it must not count
        $this->assertRefused($server, 'custom', $this->withAssertion($secret));
        $this->assertRefused($server, 'custom', ['client_id' => 'keys']);

        $this->send($server, 'custom', ['client_id' => 'secret', 'client_secret' => 'secret']);
        self::assertSame(1, $this->issuedTokens);
    }

    public function testUnauthorizedGrantTypeDoesNotUseUpAssertion(): void
    {
        $exception = $this->catchException($this->createServer(), 'client_credentials', self::insertAssertion(
            $this->withAssertion(['client_assertion' => 'no-grants'])
        ));

        self::assertSame('unauthorized_client', $exception->getErrorType());
        self::assertSame([], $this->assertionRepository->claimed);
    }

    /**
     * The repository has to throw if it is not available. That must not look like a mistake of the client.
     */
    public function testFailureOfTheRepositoryIsNotHidden(): void
    {
        $this->assertionRepository = new class () extends ClientAssertionRepository {
            public function claimClientAssertion(string $assertionId, DateTimeImmutable $expiresAt): bool
            {
                throw new RuntimeException('Storage is down');
            }
        };

        $this->expectExceptionObject(new RuntimeException('Storage is down'));
        $this->send($this->createServer(), 'client_credentials', $this->withAssertion());
    }

    public function testAccessTokenIsNotAnAssertionAndViceVersa(): void
    {
        $server = $this->createServer();
        $accessToken = $this->send($server, 'client_credentials', $this->withAssertion())['access_token'];
        $claimed = $this->assertionRepository->claimed;

        $this->catchException($server, 'client_credentials', $this->withAssertion(['client_assertion' => $accessToken]));
        self::assertSame(1, $this->events);
        self::assertSame($claimed, $this->assertionRepository->claimed);

        $validator = new BearerTokenValidator($this->createMock(AccessTokenRepositoryInterface::class));
        $validator->setPublicKey(new CryptKey('file://' . __DIR__ . '/../Stubs/public.key', null, false));

        $this->expectException(OAuthServerException::class);
        $validator->validateAuthorization(
            (new ServerRequest())->withHeader('Authorization', 'Bearer ' . self::createAssertion('keys'))
        );
    }

    public function testValidatorIsSetInAnyOrder(): void
    {
        $server = $this->createServer(false);
        $validator = new ClientAssertionValidator(self::ISSUER, $this->assertionRepository);
        self::assertNull($server->getClientAssertionValidator());

        $server->setClientAssertionValidator($validator);
        self::assertSame($validator, $server->getClientAssertionValidator());
        $this->send($server, 'client_credentials', $this->withAssertion());

        $server->enableGrantType(new ClientCredentialsGrant());
        $this->send($server, 'client_credentials', $this->withAssertion());

        self::assertSame(2, $this->issuedTokens);
    }

    public function testRefusesGrantWithoutSupport(): void
    {
        $grant = $this->createMock(GrantTypeInterface::class);
        $grant->method('getIdentifier')->willReturn('custom');
        $validator = new ClientAssertionValidator(self::ISSUER, $this->assertionRepository);

        $server = $this->createServer(false);
        $server->enableGrantType($grant);

        try {
            $server->setClientAssertionValidator($validator);
            self::fail('The grant was accepted');
        } catch (LogicException) {
            self::assertNull($server->getClientAssertionValidator());
        }

        $server = $this->createServer();
        $this->expectException(LogicException::class);
        $server->enableGrantType($grant);
    }

    /**
     * @param array<string, mixed> $parameters
     *
     * @return array<string, mixed>
     */
    private function withAssertion(array $parameters = []): array
    {
        return $parameters + [
            'client_assertion_type' => ClientAssertionValidator::ASSERTION_TYPE,
            'client_assertion' => self::createAssertion('keys'),
        ];
    }

    /**
     * Data providers run before the key is there, so they only say which assertion they want.
     *
     * @param array<string, mixed> $body
     *
     * @return array<string, mixed>
     */
    private static function insertAssertion(array $body): array
    {
        $jwt = match ($body['client_assertion'] ?? null) {
            'valid' => self::createAssertion('keys'),
            ['valid'] => [self::createAssertion('keys')],
            'foreign' => self::createAssertion('keys', new DPoPKey('ES256')),
            'other-keys', 'no-keys', 'no-grants', 'public', 'secret', 'unknown' => self::createAssertion($body['client_assertion']),
            default => null,
        };

        return $jwt === null ? $body : array_replace($body, ['client_assertion' => $jwt]);
    }

    private static function createAssertion(string $clientId, ?DPoPKey $key = null): string
    {
        static $id = 0;

        return ($key ?? self::$key)->createRawProof('{"typ":"client-authentication+jwt","alg":"ES256"}', json_encode([
            'iss' => $clientId,
            'sub' => $clientId,
            'aud' => self::ISSUER,
            'exp' => time() + 60,
            'jti' => 'id-' . ++$id,
        ], JSON_THROW_ON_ERROR));
    }

    /**
     * @param array<string, mixed>            $body
     * @param array<non-empty-string, string> $headers
     *
     * @return array<string, mixed>
     */
    private function send(AuthorizationServer $server, string $endpoint, array $body, array $headers = []): array
    {
        $request = new ServerRequest(method: 'POST', headers: $headers);

        $response = $endpoint === self::DEVICE_AUTHORIZATION
            ? $server->respondToDeviceAuthorizationRequest($request->withParsedBody($body), new Response())
            : $server->respondToAccessTokenRequest($request->withParsedBody(['grant_type' => $endpoint] + $body), new Response());

        return $this->decode($response);
    }

    /**
     * @return array<string, mixed>
     */
    private function decode(ResponseInterface $response): array
    {
        return (array) json_decode((string) $response->getBody(), true, 512, JSON_THROW_ON_ERROR);
    }

    /**
     * @param array<string, mixed>            $body
     * @param array<non-empty-string, string> $headers
     */
    private function catchException(
        AuthorizationServer $server,
        string $endpoint,
        array $body,
        array $headers = []
    ): OAuthServerException {
        try {
            $this->send($server, $endpoint, $body, $headers);
        } catch (OAuthServerException $exception) {
            return $exception;
        }

        self::fail('The request was accepted');
    }

    /**
     * @param array<string, mixed>            $body
     * @param array<non-empty-string, string> $headers
     */
    private function assertRefused(
        AuthorizationServer $server,
        string $endpoint,
        array $body,
        array $headers = []
    ): OAuthServerException {
        $this->events = 0;
        $claimed = $this->assertionRepository->claimed;

        $exception = $this->catchException($server, $endpoint, $body, $headers);

        self::assertSame('invalid_client', $exception->getErrorType());
        self::assertNull($exception->getHint(), 'The client must not learn the reason');
        self::assertSame(4, $exception->getCode());
        self::assertSame(401, $exception->getHttpStatusCode());
        self::assertSame(1, $this->events, 'The event must be emitted exactly once');
        self::assertSame($claimed, $this->assertionRepository->claimed);
        self::assertSame(0, $this->issuedTokens);
        self::assertSame([], $this->checkedSecrets, 'The secret must not even be looked at');

        return $exception;
    }

    private function createServer(bool $isEnabled = true): AuthorizationServer
    {
        $clients = [
            'keys' => new ClientAssertionClientEntity('keys', [self::$key->jwk]),
            'other-keys' => new ClientAssertionClientEntity('other-keys', [(new DPoPKey('ES256'))->jwk]),
            'no-keys' => new ClientAssertionClientEntity('no-keys', []),
            'null-keys' => new ClientAssertionClientEntity('null-keys', null),
            'public-with-keys' => new ClientAssertionClientEntity('public-with-keys', [self::$key->jwk], false),
            'no-grants' => new class ('no-grants', [self::$key->jwk]) extends ClientAssertionClientEntity {
                public function supportsGrantType(string $grantType): bool
                {
                    return false;
                }
            },
            'public' => new ClientEntity(),
            'secret' => new ClientEntity(),
        ];
        $clients['public']->setIdentifier('public');
        $clients['secret']->setIdentifier('secret');
        $clients['secret']->setConfidential();

        $clientRepository = $this->createMock(ClientRepositoryInterface::class);
        $clientRepository->method('getClientEntity')->willReturnCallback(static fn (string $id) => $clients[$id] ?? null);
        $clientRepository->method('validateClient')->willReturnCallback(function (string $id, ?string $secret) use ($clients): bool {
            if (!$clients[$id] instanceof ClientAssertionClientEntity || $clients[$id]->getClientAssertionKeys() === null) {
                return $secret === 'secret';
            }

            $this->checkedSecrets[] = $id;

            return true;
        });

        $accessTokenRepository = $this->createMock(AccessTokenRepositoryInterface::class);
        $accessTokenRepository->method('getNewToken')->willReturnCallback(static function (ClientEntity $client): AccessTokenEntity {
            $token = new AccessTokenEntity();
            $token->setClient($client);

            return $token;
        });
        $accessTokenRepository->method('persistNewAccessToken')->willReturnCallback(function (): void {
            ++$this->issuedTokens;
        });

        $scope = new ScopeEntity();
        $scope->setIdentifier('basic');
        $scopeRepository = $this->createMock(ScopeRepositoryInterface::class);
        $scopeRepository->method('getScopeEntityByIdentifier')->willReturn($scope);
        $scopeRepository->method('finalizeScopes')->willReturnArgument(0);

        $server = new AuthorizationServer(
            $clientRepository,
            $accessTokenRepository,
            $scopeRepository,
            new CryptKey('file://' . __DIR__ . '/../Stubs/private.key', null, false),
            'an encryption key that is long enough'
        );
        $server->setDefaultScope('basic');
        $server->getEmitter()->subscribeTo(RequestEvent::CLIENT_AUTHENTICATION_FAILED, function (): void {
            ++$this->events;
        });

        if ($isEnabled) {
            $server->setClientAssertionValidator(new ClientAssertionValidator(self::ISSUER, $this->assertionRepository));
        }

        foreach ($this->createGrants() as $grant) {
            $server->enableGrantType($grant);
        }

        return $server;
    }

    /**
     * @return list<GrantTypeInterface>
     */
    private function createGrants(): array
    {
        $refreshTokenRepository = $this->createMock(RefreshTokenRepositoryInterface::class);
        $refreshTokenRepository->method('getNewRefreshToken')->willReturnCallback(static fn () => new RefreshTokenEntity());
        $authCodeRepository = $this->createMock(AuthCodeRepositoryInterface::class);
        $authCodeRepository->method('getNewAuthCode')->willReturnCallback(static fn () => new AuthCodeEntity());
        $userRepository = $this->createMock(UserRepositoryInterface::class);
        $userRepository->method('getUserEntityByUserCredentials')->willReturn(new UserEntity());
        $deviceCodeRepository = $this->createMock(DeviceCodeRepositoryInterface::class);
        $deviceCodeRepository->method('getNewDeviceCode')->willReturnCallback(static fn () => new DeviceCodeEntity());
        $deviceCodeRepository->method('persistDeviceCode')->willReturnCallback(function (DeviceCodeEntity $deviceCode): void {
            $this->deviceCode = $deviceCode;
        });
        $deviceCodeRepository->method('getDeviceCodeEntityByDeviceCode')->willReturnCallback(fn () => $this->deviceCode);

        return [
            new AuthCodeGrant($authCodeRepository, $refreshTokenRepository, new DateInterval('PT1M')),
            new ClientCredentialsGrant(),
            new PasswordGrant($userRepository, $refreshTokenRepository),
            new RefreshTokenGrant($refreshTokenRepository),
            new DeviceCodeGrant($deviceCodeRepository, $refreshTokenRepository, new DateInterval('PT1M'), 'https://as.example/device'),
        ];
    }
}
