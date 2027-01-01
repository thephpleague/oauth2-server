<?php

declare(strict_types=1);

namespace LeagueTests\Metadata;

use Closure;
use DateInterval;
use InvalidArgumentException;
use Laminas\Diactoros\Response;
use League\OAuth2\Server\AuthorizationServer;
use League\OAuth2\Server\CodeChallengeVerifiers\S256Verifier;
use League\OAuth2\Server\Grant\AbstractAuthorizeGrant;
use League\OAuth2\Server\Grant\AuthCodeGrant;
use League\OAuth2\Server\Grant\ClientCredentialsGrant;
use League\OAuth2\Server\Grant\DeviceCodeGrant;
use League\OAuth2\Server\Grant\GrantTypeInterface;
use League\OAuth2\Server\Grant\ImplicitGrant;
use League\OAuth2\Server\Grant\PasswordGrant;
use League\OAuth2\Server\Grant\RefreshTokenGrant;
use League\OAuth2\Server\Metadata\AuthorizationServerMetadata;
use League\OAuth2\Server\Repositories\AccessTokenRepositoryInterface;
use League\OAuth2\Server\Repositories\AuthCodeRepositoryInterface;
use League\OAuth2\Server\Repositories\ClientRepositoryInterface;
use League\OAuth2\Server\Repositories\DeviceCodeRepositoryInterface;
use League\OAuth2\Server\Repositories\RefreshTokenRepositoryInterface;
use League\OAuth2\Server\Repositories\ScopeRepositoryInterface;
use League\OAuth2\Server\Repositories\UserRepositoryInterface;
use LeagueTests\Stubs\GrantType;
use LogicException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use ReflectionProperty;

use function array_keys;
use function base64_encode;
use function chmod;
use function json_decode;
use function json_encode;
use function random_bytes;

class AuthorizationServerMetadataTest extends TestCase
{
    private const ISSUER = 'https://as.example';

    public function setUp(): void
    {
        chmod(__DIR__ . '/../Stubs/private.key', 0600);
    }

    private function createServer(GrantTypeInterface ...$grants): AuthorizationServer
    {
        $server = new AuthorizationServer(
            $this->getMockBuilder(ClientRepositoryInterface::class)->getMock(),
            $this->getMockBuilder(AccessTokenRepositoryInterface::class)->getMock(),
            $this->getMockBuilder(ScopeRepositoryInterface::class)->getMock(),
            'file://' . __DIR__ . '/../Stubs/private.key',
            base64_encode(random_bytes(36))
        );

        foreach ($grants as $grant) {
            $server->enableGrantType($grant);
        }

        return $server;
    }

    private function createAuthCodeGrant(): AuthCodeGrant
    {
        return new AuthCodeGrant(
            $this->getMockBuilder(AuthCodeRepositoryInterface::class)->getMock(),
            $this->getMockBuilder(RefreshTokenRepositoryInterface::class)->getMock(),
            new DateInterval('PT10M')
        );
    }

    /**
     * @param class-string<GrantTypeInterface> $grant
     */
    private function createGrant(string $grant): GrantTypeInterface
    {
        $refreshTokenRepository = $this->getMockBuilder(RefreshTokenRepositoryInterface::class)->getMock();

        return match ($grant) {
            AuthCodeGrant::class => $this->createAuthCodeGrant(),
            ImplicitGrant::class => new ImplicitGrant(new DateInterval('PT10M')),
            ClientCredentialsGrant::class => new ClientCredentialsGrant(),
            PasswordGrant::class => new PasswordGrant(
                $this->getMockBuilder(UserRepositoryInterface::class)->getMock(),
                $refreshTokenRepository
            ),
            DeviceCodeGrant::class => new DeviceCodeGrant(
                $this->getMockBuilder(DeviceCodeRepositoryInterface::class)->getMock(),
                $refreshTokenRepository,
                new DateInterval('PT10M'),
                'https://as.example/device'
            ),
            RefreshTokenGrant::class => new RefreshTokenGrant($refreshTokenRepository),
            default => throw new LogicException('Unknown grant'),
        };
    }

    private static function createMetadata(): AuthorizationServerMetadata
    {
        return (new AuthorizationServerMetadata(self::ISSUER))
            ->setAuthorizationEndpoint('https://as.example/authorize')
            ->setTokenEndpoint('https://as.example/token')
            ->setGrantTypesSupported(['authorization_code'])
            ->setResponseTypesSupported(['code']);
    }

    public function testFromAuthorizationServerWithAuthCodeGrant(): void
    {
        $metadata = AuthorizationServerMetadata::fromAuthorizationServer(
            $this->createServer($this->createAuthCodeGrant()),
            self::ISSUER
        );

        $metadata
            ->setAuthorizationEndpoint('https://as.example/authorize')
            ->setTokenEndpoint('https://as.example/token');

        self::assertSame([
            'issuer' => self::ISSUER,
            'authorization_endpoint' => 'https://as.example/authorize',
            'token_endpoint' => 'https://as.example/token',
            'response_types_supported' => ['code'],
            'response_modes_supported' => ['query'],
            'grant_types_supported' => ['authorization_code'],
            'token_endpoint_auth_methods_supported' => ['client_secret_basic', 'client_secret_post', 'none'],
            'code_challenge_methods_supported' => ['S256', 'plain'],
        ], $metadata->toArray());
    }

    public function testFromAuthorizationServerWithAllGrants(): void
    {
        $metadata = AuthorizationServerMetadata::fromAuthorizationServer(
            $this->createServer(
                $this->createGrant(AuthCodeGrant::class),
                $this->createGrant(ImplicitGrant::class),
                $this->createGrant(ClientCredentialsGrant::class),
                $this->createGrant(PasswordGrant::class),
                $this->createGrant(DeviceCodeGrant::class),
                $this->createGrant(RefreshTokenGrant::class)
            ),
            self::ISSUER
        );

        $document = $metadata
            ->setAuthorizationEndpoint('https://as.example/authorize')
            ->setTokenEndpoint('https://as.example/token')
            ->toArray();

        self::assertSame([
            'authorization_code',
            'implicit',
            'client_credentials',
            'password',
            'urn:ietf:params:oauth:grant-type:device_code',
            'refresh_token',
        ], $document['grant_types_supported']);
        self::assertSame(['code', 'token'], $document['response_types_supported']);
        self::assertSame(['query', 'fragment'], $document['response_modes_supported']);
    }

    public function testFromAuthorizationServerWithClientCredentialsGrant(): void
    {
        $metadata = AuthorizationServerMetadata::fromAuthorizationServer(
            $this->createServer(new ClientCredentialsGrant()),
            self::ISSUER
        );

        // Public clients cannot use this grant, and nothing uses the authorization endpoint
        self::assertSame([
            'issuer' => self::ISSUER,
            'token_endpoint' => 'https://as.example/token',
            'grant_types_supported' => ['client_credentials'],
            'token_endpoint_auth_methods_supported' => ['client_secret_basic', 'client_secret_post'],
        ], $metadata->setTokenEndpoint('https://as.example/token')->toArray());
    }

    /**
     * @param class-string<GrantTypeInterface> $grant
     * @param list<string>                     $authMethods
     */
    #[DataProvider('tokenEndpointAuthMethods')]
    public function testTokenEndpointAuthMethodsOfSingleGrant(string $grant, array $authMethods): void
    {
        $metadata = AuthorizationServerMetadata::fromAuthorizationServer(
            $this->createServer($this->createGrant($grant)),
            self::ISSUER
        );

        $document = $metadata
            ->setAuthorizationEndpoint('https://as.example/authorize')
            ->setTokenEndpoint('https://as.example/token')
            ->toArray();

        self::assertSame($authMethods, $document['token_endpoint_auth_methods_supported']);
    }

    /**
     * @return iterable<array{class-string<GrantTypeInterface>, list<string>}>
     */
    public static function tokenEndpointAuthMethods(): iterable
    {
        yield [AuthCodeGrant::class, ['client_secret_basic', 'client_secret_post', 'none']];
        yield [DeviceCodeGrant::class, ['client_secret_basic', 'client_secret_post', 'none']];
        yield [PasswordGrant::class, ['client_secret_basic', 'client_secret_post', 'none']];
        yield [RefreshTokenGrant::class, ['client_secret_basic', 'client_secret_post', 'none']];
        yield [ClientCredentialsGrant::class, ['client_secret_basic', 'client_secret_post']];
    }

    public function testFromAuthorizationServerWithImplicitGrant(): void
    {
        $metadata = AuthorizationServerMetadata::fromAuthorizationServer(
            $this->createServer(new ImplicitGrant(new DateInterval('PT10M'))),
            self::ISSUER
        );

        self::assertSame([
            'issuer' => self::ISSUER,
            'authorization_endpoint' => 'https://as.example/authorize',
            'response_types_supported' => ['token'],
            'response_modes_supported' => ['fragment'],
            'grant_types_supported' => ['implicit'],
        ], $metadata->setAuthorizationEndpoint('https://as.example/authorize')->toArray());
    }

    public function testImplicitGrantWithQueryDelimiter(): void
    {
        self::assertSame(
            ['query'],
            (new ImplicitGrant(new DateInterval('PT10M'), '?'))->getSupportedResponseModes()
        );
    }

    public function testFromAuthorizationServerWithCustomGrant(): void
    {
        $document = AuthorizationServerMetadata::fromAuthorizationServer(
            $this->createServer(new GrantType()),
            self::ISSUER
        )->setTokenEndpoint('https://as.example/token')->toArray();

        self::assertSame(['grant_type_identifier'], $document['grant_types_supported']);
        self::assertArrayNotHasKey('response_types_supported', $document);
        self::assertArrayNotHasKey('code_challenge_methods_supported', $document);
    }

    public function testFromAuthorizationServerWithUndescribedAuthorizeGrant(): void
    {
        $grant = $this->createMock(AbstractAuthorizeGrant::class);
        $grant->method('getIdentifier')->willReturn('custom');

        $metadata = AuthorizationServerMetadata::fromAuthorizationServer($this->createServer($grant), self::ISSUER)
            ->setTokenEndpoint('https://as.example/token');

        try {
            $metadata->toArray();
            self::fail('A LogicException should be thrown');
        } catch (LogicException $e) {
            self::assertSame('response_types_supported is required', $e->getMessage());
        }

        $document = $metadata
            ->setResponseTypesSupported(['custom'])
            ->setAuthorizationEndpoint('https://as.example/authorize')
            ->toArray();

        self::assertSame(['custom'], $document['response_types_supported']);
        self::assertSame(['custom'], $document['grant_types_supported']);
    }

    public function testFromAuthorizationServerReadsTheLiveCodeChallengeVerifiers(): void
    {
        $grant = $this->createAuthCodeGrant();

        (new ReflectionProperty(AuthCodeGrant::class, 'codeChallengeVerifiers'))
            ->setValue($grant, ['S256' => new S256Verifier()]);

        $document = AuthorizationServerMetadata::fromAuthorizationServer($this->createServer($grant), self::ISSUER)
            ->setAuthorizationEndpoint('https://as.example/authorize')
            ->setTokenEndpoint('https://as.example/token')
            ->toArray();

        self::assertSame(['S256'], $document['code_challenge_methods_supported']);
    }

    public function testFromAuthorizationServerWithoutGrants(): void
    {
        $this->expectException(LogicException::class);
        $this->expectExceptionMessage('grant_types_supported cannot be empty');

        AuthorizationServerMetadata::fromAuthorizationServer($this->createServer(), self::ISSUER);
    }

    public function testAllMembers(): void
    {
        $metadata = self::createMetadata()
            ->setJwksUri('https://as.example/jwks')
            ->setRegistrationEndpoint('https://as.example/register')
            ->setScopesSupported(['read', 'write'])
            ->setResponseModesSupported(['query'])
            ->setTokenEndpointAuthMethodsSupported(['private_key_jwt'])
            ->setTokenEndpointAuthSigningAlgValuesSupported(['RS256'])
            ->setServiceDocumentation('http://as.example/docs#start')
            ->setUiLocalesSupported(['en-US'])
            ->setOpPolicyUri('https://as.example/policy')
            ->setOpTosUri('https://as.example/tos')
            ->setRevocationEndpoint('https://as.example/revoke')
            ->setRevocationEndpointAuthMethodsSupported(['client_secret_jwt'])
            ->setRevocationEndpointAuthSigningAlgValuesSupported(['HS256'])
            ->setIntrospectionEndpoint('https://as.example/introspect')
            ->setIntrospectionEndpointAuthMethodsSupported(['private_key_jwt', 'Bearer'])
            ->setIntrospectionEndpointAuthSigningAlgValuesSupported(['ES256'])
            ->setCodeChallengeMethodsSupported(['S256'])
            ->setAuthorizationResponseIssParameterSupported()
            ->setDeviceAuthorizationEndpoint('https://as.example/device_authorization')
            ->setProtectedResources(['https://api.example/v1?tenant=1'])
            ->setClientIdMetadataDocumentSupported(false)
            ->setAdditionalMember('userinfo_endpoint', 'https://as.example/userinfo');

        self::assertSame([
            'issuer' => self::ISSUER,
            'authorization_endpoint' => 'https://as.example/authorize',
            'token_endpoint' => 'https://as.example/token',
            'jwks_uri' => 'https://as.example/jwks',
            'registration_endpoint' => 'https://as.example/register',
            'scopes_supported' => ['read', 'write'],
            'response_types_supported' => ['code'],
            'response_modes_supported' => ['query'],
            'grant_types_supported' => ['authorization_code'],
            'token_endpoint_auth_methods_supported' => ['private_key_jwt'],
            'token_endpoint_auth_signing_alg_values_supported' => ['RS256'],
            'service_documentation' => 'http://as.example/docs#start',
            'ui_locales_supported' => ['en-US'],
            'op_policy_uri' => 'https://as.example/policy',
            'op_tos_uri' => 'https://as.example/tos',
            'revocation_endpoint' => 'https://as.example/revoke',
            'revocation_endpoint_auth_methods_supported' => ['client_secret_jwt'],
            'revocation_endpoint_auth_signing_alg_values_supported' => ['HS256'],
            'introspection_endpoint' => 'https://as.example/introspect',
            'introspection_endpoint_auth_methods_supported' => ['private_key_jwt', 'Bearer'],
            'introspection_endpoint_auth_signing_alg_values_supported' => ['ES256'],
            'code_challenge_methods_supported' => ['S256'],
            'authorization_response_iss_parameter_supported' => true,
            'device_authorization_endpoint' => 'https://as.example/device_authorization',
            'protected_resources' => ['https://api.example/v1?tenant=1'],
            'client_id_metadata_document_supported' => false,
            'userinfo_endpoint' => 'https://as.example/userinfo',
        ], $metadata->toArray());
    }

    public function testUnsetAndEmptyMembersAreOmitted(): void
    {
        $document = self::createMetadata()
            ->setScopesSupported([])
            ->setUiLocalesSupported([])
            ->setCodeChallengeMethodsSupported([])
            ->setProtectedResources([])
            ->setAdditionalMember('empty', [])
            ->setAdditionalMember('null', null)
            ->setAdditionalMember('false', false)
            ->toArray();

        self::assertSame([
            'issuer',
            'authorization_endpoint',
            'token_endpoint',
            'response_types_supported',
            'grant_types_supported',
            'false',
        ], array_keys($document));
    }

    public function testListsAreEncodedAsJsonArraysWithoutDuplicates(): void
    {
        $metadata = self::createMetadata()->setScopesSupported([3 => 'read', 5 => 'read', 'x' => 'write']);

        self::assertSame(['read', 'write'], $metadata->toArray()['scopes_supported']);
    }

    public function testGenerateHttpResponse(): void
    {
        $metadata = self::createMetadata();
        $response = $metadata->generateHttpResponse(new Response('php://memory', 500));

        self::assertSame(200, $response->getStatusCode());
        self::assertSame(['application/json'], $response->getHeader('content-type'));
        self::assertStringContainsString('"issuer":"https://as.example"', (string) $response->getBody());
        self::assertSame($metadata->toArray(), json_decode((string) $response->getBody(), true));
        self::assertSame($metadata->toArray(), json_decode((string) json_encode($metadata), true));
    }

    public function testGenerateHttpResponseWithUnencodableMember(): void
    {
        $response = new Response();

        try {
            self::createMetadata()->setAdditionalMember('custom', "\xff")->generateHttpResponse($response);
            self::fail('A LogicException should be thrown');
        } catch (LogicException) {
            self::assertSame('', (string) $response->getBody());
        }
    }

    /**
     * @param Closure(): AuthorizationServerMetadata $createMetadata
     */
    #[DataProvider('invalidDocuments')]
    public function testInvalidDocument(Closure $createMetadata, string $message): void
    {
        $metadata = $createMetadata();

        $this->expectException(LogicException::class);
        $this->expectExceptionMessage($message);

        $metadata->generateHttpResponse(new Response());
    }

    /**
     * @return iterable<string, array{Closure(): AuthorizationServerMetadata, string}>
     */
    public static function invalidDocuments(): iterable
    {
        $new = static fn (): AuthorizationServerMetadata => new AuthorizationServerMetadata(self::ISSUER);

        yield 'response types not set' => [
            static fn () => $new()->setGrantTypesSupported(['client_credentials'])
                ->setTokenEndpoint('https://as.example/token'),
            'response_types_supported is required',
        ];
        yield 'response types empty with authorization_code' => [
            static fn () => self::createMetadata()->setResponseTypesSupported([]),
            'response_types_supported cannot be empty',
        ];
        yield 'response types empty with the default grant types' => [
            static fn () => $new()->setResponseTypesSupported([])->setTokenEndpoint('https://as.example/token'),
            'response_types_supported cannot be empty',
        ];
        yield 'response types empty with implicit' => [
            static fn () => self::createMetadata()->setGrantTypesSupported(['implicit'])->setResponseTypesSupported([]),
            'response_types_supported cannot be empty',
        ];
        yield 'no authorization endpoint with authorization_code' => [
            static fn () => $new()->setGrantTypesSupported(['authorization_code'])
                ->setResponseTypesSupported(['code'])
                ->setTokenEndpoint('https://as.example/token'),
            'authorization_endpoint is required',
        ];
        yield 'no authorization endpoint with a custom grant that has a response type' => [
            static fn () => $new()->setGrantTypesSupported(['custom'])
                ->setResponseTypesSupported(['custom'])
                ->setTokenEndpoint('https://as.example/token'),
            'authorization_endpoint is required',
        ];
        yield 'no token endpoint' => [
            static fn () => $new()->setGrantTypesSupported(['implicit', 'authorization_code'])
                ->setResponseTypesSupported(['code', 'token'])
                ->setAuthorizationEndpoint('https://as.example/authorize'),
            'token_endpoint is required',
        ];
        yield 'no token endpoint with the default grant types' => [
            static fn () => $new()->setResponseTypesSupported(['token'])
                ->setAuthorizationEndpoint('https://as.example/authorize'),
            'token_endpoint is required',
        ];
        yield 'private_key_jwt without algorithms at the token endpoint' => [
            static fn () => self::createMetadata()->setTokenEndpointAuthMethodsSupported(['private_key_jwt']),
            'token_endpoint_auth_signing_alg_values_supported is required',
        ];
        yield 'client_secret_jwt with empty algorithms at the revocation endpoint' => [
            static fn () => self::createMetadata()
                ->setRevocationEndpointAuthMethodsSupported(['client_secret_basic', 'client_secret_jwt'])
                ->setRevocationEndpointAuthSigningAlgValuesSupported([]),
            'revocation_endpoint_auth_signing_alg_values_supported is required',
        ];
        yield 'private_key_jwt without algorithms at the introspection endpoint' => [
            static fn () => self::createMetadata()->setIntrospectionEndpointAuthMethodsSupported(['private_key_jwt']),
            'introspection_endpoint_auth_signing_alg_values_supported is required',
        ];
    }

    #[DataProvider('invalidIssuers')]
    public function testInvalidIssuer(string $issuer): void
    {
        $this->expectException(InvalidArgumentException::class);

        new AuthorizationServerMetadata($issuer);
    }

    #[DataProvider('invalidIssuers')]
    public function testWellKnownUrlOfInvalidIssuer(string $issuer): void
    {
        $this->expectException(InvalidArgumentException::class);

        AuthorizationServerMetadata::getWellKnownUrl($issuer);
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function invalidIssuers(): iterable
    {
        yield 'empty' => [''];
        yield 'http' => ['http://as.example'];
        yield 'no scheme' => ['as.example'];
        yield 'scheme relative' => ['//as.example'];
        yield 'no host' => ['https:///tenant1'];
        yield 'no authority' => ['https:as.example'];
        yield 'query' => ['https://as.example?tenant=1'];
        yield 'empty query' => ['https://as.example/?'];
        yield 'fragment' => ['https://as.example#tenant'];
        yield 'empty fragment' => ['https://as.example/#'];
        yield 'user information' => ['https://user:secret@as.example'];
        yield 'whitespace' => ['https://as.example/tenant 1'];
        yield 'line break' => ["https://as.example\r\n"];
        yield 'trailing newline' => ["https://as.example\n"];
        yield 'backslash' => ['https://as.example\\tenant'];
        yield 'invalid percent-encoding' => ['https://as.example/%zz'];
        yield 'incomplete percent-encoding' => ['https://as.example/%'];
        yield 'unclosed IPv6 address' => ['https://[::1'];
        yield 'invalid IPv6 address' => ['https://[zz]'];
        yield 'brackets in the host' => ['https://a[b]c'];
        yield 'port out of range' => ['https://as.example:65536'];
    }

    #[DataProvider('wellKnownUrls')]
    public function testGetWellKnownUrl(string $issuer, string $url): void
    {
        self::assertSame($url, AuthorizationServerMetadata::getWellKnownUrl($issuer));
        self::assertSame($issuer, (new AuthorizationServerMetadata($issuer))->getIssuer());
    }

    /**
     * @return iterable<array{string, string}>
     */
    public static function wellKnownUrls(): iterable
    {
        $base = '/.well-known/oauth-authorization-server';

        yield ['https://as.example', 'https://as.example' . $base];
        yield ['https://as.example/', 'https://as.example' . $base];
        yield ['https://as.example/tenant1', 'https://as.example' . $base . '/tenant1'];
        yield ['https://as.example/tenant1/', 'https://as.example' . $base . '/tenant1'];
        yield ['https://as.example:8443/a/b', 'https://as.example:8443' . $base . '/a/b'];
        yield ['https://[2001:db8::1]:8443/a', 'https://[2001:db8::1]:8443' . $base . '/a'];
        yield ['HTTPS://AS.example:65535/%C3%A9', 'HTTPS://AS.example:65535' . $base . '/%C3%A9'];
    }

    public function testGetWellKnownUrlWithSuffix(): void
    {
        self::assertSame(
            'https://as.example/.well-known/openid-configuration/tenant1',
            AuthorizationServerMetadata::getWellKnownUrl('https://as.example/tenant1', 'openid-configuration')
        );

        $this->expectException(InvalidArgumentException::class);

        AuthorizationServerMetadata::getWellKnownUrl(self::ISSUER, 'a/b');
    }

    public function testGetWellKnownUrlRefusesSuffixWithTrailingNewline(): void
    {
        $this->expectException(InvalidArgumentException::class);

        AuthorizationServerMetadata::getWellKnownUrl(self::ISSUER, "openid-configuration\n");
    }

    /**
     * @param Closure(AuthorizationServerMetadata): mixed $set
     */
    #[DataProvider('invalidValues')]
    public function testInvalidValue(Closure $set): void
    {
        $metadata = self::createMetadata();

        $this->expectException(InvalidArgumentException::class);

        $set($metadata);
    }

    /**
     * @param Closure(AuthorizationServerMetadata, mixed[]): mixed $set
     */
    #[DataProvider('listSetters')]
    public function testListsMustContainStrings(Closure $set): void
    {
        foreach ([1, null, [], "\xff", ''] as $value) {
            try {
                $set(self::createMetadata(), [$value]);
                self::fail('An InvalidArgumentException should be thrown');
            } catch (InvalidArgumentException $e) {
                self::assertStringContainsString('must only contain non-empty UTF-8 strings', $e->getMessage());
            }
        }
    }

    /**
     * @return iterable<string, array{Closure(AuthorizationServerMetadata, string[]): mixed}>
     */
    public static function listSetters(): iterable
    {
        yield 'scopes supported' => [static fn (AuthorizationServerMetadata $m, array $v) => $m->setScopesSupported($v)];
        yield 'response types supported' => [static fn (AuthorizationServerMetadata $m, array $v) => $m->setResponseTypesSupported($v)];
        yield 'grant types supported' => [static fn (AuthorizationServerMetadata $m, array $v) => $m->setGrantTypesSupported($v)];
        yield 'token endpoint auth signing alg values supported' => [static fn (AuthorizationServerMetadata $m, array $v) => $m->setTokenEndpointAuthSigningAlgValuesSupported($v)];
        yield 'ui locales supported' => [static fn (AuthorizationServerMetadata $m, array $v) => $m->setUiLocalesSupported($v)];
        yield 'protected resources' => [static fn (AuthorizationServerMetadata $m, array $v) => $m->setProtectedResources($v)];
    }

    /**
     * @return iterable<string, array{Closure(AuthorizationServerMetadata): mixed}>
     */
    public static function invalidValues(): iterable
    {
        yield 'http authorization endpoint' => [
            static fn (AuthorizationServerMetadata $m) => $m->setAuthorizationEndpoint('http://as.example/authorize'),
        ];
        yield 'relative token endpoint' => [
            static fn (AuthorizationServerMetadata $m) => $m->setTokenEndpoint('/token'),
        ];
        yield 'token endpoint with fragment' => [
            static fn (AuthorizationServerMetadata $m) => $m->setTokenEndpoint('https://as.example/token#'),
        ];
        yield 'http jwks uri' => [
            static fn (AuthorizationServerMetadata $m) => $m->setJwksUri('http://as.example/jwks'),
        ];
        yield 'http registration endpoint' => [
            static fn (AuthorizationServerMetadata $m) => $m->setRegistrationEndpoint('http://as.example/register'),
        ];
        yield 'http revocation endpoint' => [
            static fn (AuthorizationServerMetadata $m) => $m->setRevocationEndpoint('http://as.example/revoke'),
        ];
        yield 'http introspection endpoint' => [
            static fn (AuthorizationServerMetadata $m) => $m->setIntrospectionEndpoint('http://as.example/introspect'),
        ];
        yield 'http device authorization endpoint' => [
            static fn (AuthorizationServerMetadata $m) => $m->setDeviceAuthorizationEndpoint('http://as.example/device'),
        ];
        yield 'relative service documentation' => [
            static fn (AuthorizationServerMetadata $m) => $m->setServiceDocumentation('/docs'),
        ];
        yield 'relative terms of service' => [
            static fn (AuthorizationServerMetadata $m) => $m->setOpTosUri('/tos'),
        ];
        yield 'javascript policy uri' => [
            static fn (AuthorizationServerMetadata $m) => $m->setOpPolicyUri('javascript:alert(1)'),
        ];
        yield 'http protected resource' => [
            static fn (AuthorizationServerMetadata $m) => $m->setProtectedResources(['http://api.example']),
        ];
        yield 'two scopes in one element' => [
            static fn (AuthorizationServerMetadata $m) => $m->setScopesSupported(['read write']),
        ];
        yield 'scope with trailing newline' => [
            static fn (AuthorizationServerMetadata $m) => $m->setScopesSupported(["read\n"]),
        ];
        yield 'empty response type' => [
            static fn (AuthorizationServerMetadata $m) => $m->setResponseTypesSupported(['']),
        ];
        yield 'empty response modes' => [
            static fn (AuthorizationServerMetadata $m) => $m->setResponseModesSupported([]),
        ];
        yield 'empty grant types' => [
            static fn (AuthorizationServerMetadata $m) => $m->setGrantTypesSupported([]),
        ];
        yield 'empty token endpoint auth methods' => [
            static fn (AuthorizationServerMetadata $m) => $m->setTokenEndpointAuthMethodsSupported([]),
        ];
        yield 'empty revocation endpoint auth methods' => [
            static fn (AuthorizationServerMetadata $m) => $m->setRevocationEndpointAuthMethodsSupported([]),
        ];
        yield 'none at the token endpoint' => [
            static fn (AuthorizationServerMetadata $m) => $m
                ->setTokenEndpointAuthSigningAlgValuesSupported(['RS256', 'none']),
        ];
        yield 'none at the revocation endpoint' => [
            static fn (AuthorizationServerMetadata $m) => $m
                ->setRevocationEndpointAuthSigningAlgValuesSupported(['none']),
        ];
        yield 'none at the introspection endpoint' => [
            static fn (AuthorizationServerMetadata $m) => $m
                ->setIntrospectionEndpointAuthSigningAlgValuesSupported(['None']),
        ];
        yield 'additional member without name' => [
            static fn (AuthorizationServerMetadata $m) => $m->setAdditionalMember('', 'foo'),
        ];
        yield 'additional member overrides issuer' => [
            static fn (AuthorizationServerMetadata $m) => $m->setAdditionalMember('issuer', 'https://evil.example'),
        ];
        yield 'additional member overrides an unset typed member' => [
            static fn (AuthorizationServerMetadata $m) => $m->setAdditionalMember('protected_resources', ['foo']),
        ];
        yield 'signed metadata' => [
            static fn (AuthorizationServerMetadata $m) => $m->setAdditionalMember('signed_metadata', 'a.b.c'),
        ];
    }
}
