<?php

declare(strict_types=1);

namespace LeagueTests\Grant;

use DateInterval;
use Laminas\Diactoros\Response;
use Laminas\Diactoros\ServerRequest;
use League\OAuth2\Server\CryptKey;
use League\OAuth2\Server\Entities\AccessTokenEntityInterface;
use League\OAuth2\Server\Entities\AuthCodeEntityInterface;
use League\OAuth2\Server\Entities\RefreshTokenEntityInterface;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\Grant\AbstractGrant;
use League\OAuth2\Server\Repositories\AccessTokenRepositoryInterface;
use League\OAuth2\Server\Repositories\AuthCodeRepositoryInterface;
use League\OAuth2\Server\Repositories\ClientRepositoryInterface;
use League\OAuth2\Server\Repositories\RefreshTokenRepositoryInterface;
use League\OAuth2\Server\Repositories\ScopeRepositoryInterface;
use League\OAuth2\Server\RequestTypes\AuthorizationRequest;
use LeagueTests\Stubs\AccessTokenEntity;
use LeagueTests\Stubs\AuthCodeEntity;
use LeagueTests\Stubs\ClientEntity;
use LeagueTests\Stubs\RefreshTokenEntity;
use LeagueTests\Stubs\ScopeEntity;
use LogicException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use ReflectionClass;

use function base64_encode;
use function chr;
use function range;

class AbstractGrantTest extends TestCase
{
    public function testHttpBasicWithPassword(): void
    {
        $grantMock = $this->getMockBuilder(AbstractGrant::class)
            ->onlyMethods(['getIdentifier', 'respondToAccessTokenRequest'])
            ->getMock();
        $abstractGrantReflection = new ReflectionClass($grantMock);

        $serverRequest = (new ServerRequest())->withHeader('Authorization', 'Basic ' . base64_encode('Open:Sesame'));
        $basicAuthMethod = $abstractGrantReflection->getMethod('getBasicAuthCredentials');

        self::assertSame(['Open', 'Sesame'], $basicAuthMethod->invoke($grantMock, $serverRequest));
    }

    public function testHttpBasicNoPassword(): void
    {
        $grantMock = $this->getMockBuilder(AbstractGrant::class)
            ->onlyMethods(['getIdentifier', 'respondToAccessTokenRequest'])
            ->getMock();
        $abstractGrantReflection = new ReflectionClass($grantMock);

        $serverRequest = (new ServerRequest())->withHeader('Authorization', 'Basic ' . base64_encode('Open:'));
        $basicAuthMethod = $abstractGrantReflection->getMethod('getBasicAuthCredentials');

        self::assertSame(['Open', ''], $basicAuthMethod->invoke($grantMock, $serverRequest));
    }

    public function testHttpBasicNotBasic(): void
    {
        $grantMock = $this->getMockBuilder(AbstractGrant::class)
            ->onlyMethods(['getIdentifier', 'respondToAccessTokenRequest'])
            ->getMock();
        $abstractGrantReflection = new ReflectionClass($grantMock);

        $serverRequest = (new ServerRequest())->withHeader('Authorization', 'Foo ' . base64_encode('Open:Sesame'));
        $basicAuthMethod = $abstractGrantReflection->getMethod('getBasicAuthCredentials');

        self::assertSame([null, null], $basicAuthMethod->invoke($grantMock, $serverRequest));
    }

    public function testHttpBasicCaseInsensitive(): void
    {
        $grantMock = $this->getMockBuilder(AbstractGrant::class)
            ->onlyMethods(['getIdentifier', 'respondToAccessTokenRequest'])
            ->getMock();
        $abstractGrantReflection = new ReflectionClass($grantMock);

        $serverRequest = (new ServerRequest())->withHeader('Authorization', 'bAsIc ' . base64_encode('Open:Sesame'));
        $basicAuthMethod = $abstractGrantReflection->getMethod('getBasicAuthCredentials');

        self::assertSame(['Open', 'Sesame'], $basicAuthMethod->invoke($grantMock, $serverRequest));
    }

    public function testHttpBasicNotBase64(): void
    {
        $grantMock = $this->getMockBuilder(AbstractGrant::class)
            ->onlyMethods(['getIdentifier', 'respondToAccessTokenRequest'])
            ->getMock();
        $abstractGrantReflection = new ReflectionClass($grantMock);

        $serverRequest = (new ServerRequest())->withHeader('Authorization', 'Basic ||');
        $basicAuthMethod = $abstractGrantReflection->getMethod('getBasicAuthCredentials');

        self::assertSame([null, null], $basicAuthMethod->invoke($grantMock, $serverRequest));
    }

    public function testHttpBasicNoColon(): void
    {
        $grantMock = $this->getMockBuilder(AbstractGrant::class)
            ->onlyMethods(['getIdentifier', 'respondToAccessTokenRequest'])
            ->getMock();
        $abstractGrantReflection = new ReflectionClass($grantMock);

        $serverRequest = (new ServerRequest())->withHeader('Authorization', 'Basic ' . base64_encode('OpenSesame'));
        $basicAuthMethod = $abstractGrantReflection->getMethod('getBasicAuthCredentials');

        self::assertSame([null, null], $basicAuthMethod->invoke($grantMock, $serverRequest));
    }

    public function testGetClientCredentialsClientSecretNotAString(): void
    {
        $clientRepositoryMock = $this->getMockBuilder(ClientRepositoryInterface::class)->getMock();

        $grantMock = $this->getMockBuilder(AbstractGrant::class)
            ->onlyMethods(['getIdentifier', 'respondToAccessTokenRequest'])
            ->getMock();
        $grantMock->setClientRepository($clientRepositoryMock);

        $abstractGrantReflection = new ReflectionClass($grantMock);

        $serverRequest = new ServerRequest(
            [],
            [],
            null,
            'POST',
            'php://input',
            [],
            [],
            [],
            [
                'client_id'     => 'client_id',
                'client_secret' => ['not', 'a', 'string'],
            ]
        );
        $getClientCredentialsMethod = $abstractGrantReflection->getMethod('getClientCredentials');

        $this->expectException(OAuthServerException::class);

        $getClientCredentialsMethod->invoke($grantMock, $serverRequest, true, true);
    }

    public function testValidateClientPublic(): void
    {
        $client = new ClientEntity();
        $client->setRedirectUri('http://foo/bar');

        $clientRepositoryMock = $this->getMockBuilder(ClientRepositoryInterface::class)->getMock();

        $clientRepositoryMock->method('getClientEntity')->willReturn($client);
        $clientRepositoryMock->method('validateClient')->willReturn(true);

        $grantMock = $this->getMockBuilder(AbstractGrant::class)
            ->onlyMethods(['getIdentifier', 'respondToAccessTokenRequest'])
            ->getMock();
        $grantMock->setClientRepository($clientRepositoryMock);

        $abstractGrantReflection = new ReflectionClass($grantMock);

        $serverRequest = (new ServerRequest())->withParsedBody([
            'client_id' => 'foo',
        ]);

        $validateClientMethod = $abstractGrantReflection->getMethod('validateClient');

        $result = $validateClientMethod->invoke($grantMock, $serverRequest);
        self::assertEquals($client, $result);
    }

    public function testValidateClientConfidential(): void
    {
        $client = new ClientEntity();
        $client->setRedirectUri('http://foo/bar');

        $clientRepositoryMock = $this->getMockBuilder(ClientRepositoryInterface::class)->getMock();

        $clientRepositoryMock->method('getClientEntity')->willReturn($client);
        $clientRepositoryMock->method('validateClient')->willReturn(true);

        $grantMock = $this->getMockBuilder(AbstractGrant::class)
            ->onlyMethods(['getIdentifier', 'respondToAccessTokenRequest'])
            ->getMock();
        $grantMock->setClientRepository($clientRepositoryMock);

        $abstractGrantReflection = new ReflectionClass($grantMock);

        $serverRequest = (new ServerRequest())->withParsedBody([
            'client_id'     => 'foo',
            'client_secret' => 'bar',
            'redirect_uri'  => 'http://foo/bar',
        ]);

        $validateClientMethod = $abstractGrantReflection->getMethod('validateClient');

        $result = $validateClientMethod->invoke($grantMock, $serverRequest, true, true);
        self::assertEquals($client, $result);
    }

    public function testValidateClientMissingClientId(): void
    {
        $client = new ClientEntity();
        $clientRepositoryMock = $this->getMockBuilder(ClientRepositoryInterface::class)->getMock();
        $clientRepositoryMock->method('getClientEntity')->willReturn($client);

        $grantMock = $this->getMockBuilder(AbstractGrant::class)
            ->onlyMethods(['getIdentifier', 'respondToAccessTokenRequest'])
            ->getMock();
        $grantMock->setClientRepository($clientRepositoryMock);

        $abstractGrantReflection = new ReflectionClass($grantMock);

        $serverRequest = new ServerRequest();
        $validateClientMethod = $abstractGrantReflection->getMethod('validateClient');

        $this->expectException(OAuthServerException::class);

        $validateClientMethod->invoke($grantMock, $serverRequest, true, true);
    }

    public function testValidateClientMissingClientSecret(): void
    {
        $clientRepositoryMock = $this->getMockBuilder(ClientRepositoryInterface::class)->getMock();
        $clientRepositoryMock->method('validateClient')->willReturn(false);

        $grantMock = $this->getMockBuilder(AbstractGrant::class)
            ->onlyMethods(['getIdentifier', 'respondToAccessTokenRequest'])
            ->getMock();
        $grantMock->setClientRepository($clientRepositoryMock);

        $abstractGrantReflection = new ReflectionClass($grantMock);

        $serverRequest = (new ServerRequest())->withParsedBody([
            'client_id' => 'foo',
        ]);

        $validateClientMethod = $abstractGrantReflection->getMethod('validateClient');

        $this->expectException(OAuthServerException::class);

        $validateClientMethod->invoke($grantMock, $serverRequest, true, true);
    }

    public function testValidateClientInvalidClientSecret(): void
    {
        $clientRepositoryMock = $this->getMockBuilder(ClientRepositoryInterface::class)->getMock();
        $clientRepositoryMock->method('validateClient')->willReturn(false);

        $grantMock = $this->getMockBuilder(AbstractGrant::class)
            ->onlyMethods(['getIdentifier', 'respondToAccessTokenRequest'])
            ->getMock();
        $grantMock->setClientRepository($clientRepositoryMock);

        $abstractGrantReflection = new ReflectionClass($grantMock);

        $serverRequest = (new ServerRequest())->withParsedBody([
            'client_id'     => 'foo',
            'client_secret' => 'foo',
        ]);

        $validateClientMethod = $abstractGrantReflection->getMethod('validateClient');

        $this->expectException(OAuthServerException::class);

        $validateClientMethod->invoke($grantMock, $serverRequest, true, true);
    }

    public function testValidateClientBadClient(): void
    {
        $clientRepositoryMock = $this->getMockBuilder(ClientRepositoryInterface::class)->getMock();
        $clientRepositoryMock->method('validateClient')->willReturn(false);

        $grantMock = $this->getMockBuilder(AbstractGrant::class)
            ->onlyMethods(['getIdentifier', 'respondToAccessTokenRequest'])
            ->getMock();
        $grantMock->setClientRepository($clientRepositoryMock);

        $abstractGrantReflection = new ReflectionClass($grantMock);

        $serverRequest = (new ServerRequest())->withParsedBody([
            'client_id'     => 'foo',
            'client_secret' => 'bar',
        ]);

        $validateClientMethod = $abstractGrantReflection->getMethod('validateClient');

        $this->expectException(OAuthServerException::class);

        $validateClientMethod->invoke($grantMock, $serverRequest, true);
    }

    public function testCanRespondToRequest(): void
    {
        $grantMock = $this->getMockBuilder(AbstractGrant::class)
            ->onlyMethods(['getIdentifier', 'respondToAccessTokenRequest'])
            ->getMock();
        $grantMock->method('getIdentifier')->willReturn('foobar');
        $grantMock->setDefaultScope('defaultScope');

        $serverRequest = (new ServerRequest())->withParsedBody([
            'grant_type' => 'foobar',
        ]);

        self::assertTrue($grantMock->canRespondToAccessTokenRequest($serverRequest));
    }

    public function testIssueRefreshToken(): void
    {
        $refreshTokenRepoMock = $this->getMockBuilder(RefreshTokenRepositoryInterface::class)->getMock();
        $refreshTokenRepoMock
            ->expects(self::once())
            ->method('getNewRefreshToken')
            ->willReturn(new RefreshTokenEntity());

        $grantMock = $this->getMockBuilder(AbstractGrant::class)
            ->onlyMethods(['getIdentifier', 'respondToAccessTokenRequest'])
            ->getMock();
        $grantMock->setRefreshTokenTTL(new DateInterval('PT1M'));
        $grantMock->setRefreshTokenRepository($refreshTokenRepoMock);

        $abstractGrantReflection = new ReflectionClass($grantMock);
        $issueRefreshTokenMethod = $abstractGrantReflection->getMethod('issueRefreshToken');

        $accessToken = new AccessTokenEntity();
        $accessToken->setClient(new ClientEntity());

        /** @var RefreshTokenEntityInterface $refreshToken */
        $refreshToken = $issueRefreshTokenMethod->invoke($grantMock, $accessToken);

        self::assertEquals($accessToken, $refreshToken->getAccessToken());
    }

    public function testIssueNullRefreshToken(): void
    {
        $refreshTokenRepoMock = $this->getMockBuilder(RefreshTokenRepositoryInterface::class)->getMock();
        $refreshTokenRepoMock
            ->expects(self::once())
            ->method('getNewRefreshToken')
            ->willReturn(null);

        $grantMock = $this->getMockBuilder(AbstractGrant::class)
            ->onlyMethods(['getIdentifier', 'respondToAccessTokenRequest'])
            ->getMock();
        $grantMock->setRefreshTokenTTL(new DateInterval('PT1M'));
        $grantMock->setRefreshTokenRepository($refreshTokenRepoMock);

        $abstractGrantReflection = new ReflectionClass($grantMock);
        $issueRefreshTokenMethod = $abstractGrantReflection->getMethod('issueRefreshToken');

        $accessToken = new AccessTokenEntity();
        $accessToken->setClient(new ClientEntity());
        self::assertNull($issueRefreshTokenMethod->invoke($grantMock, $accessToken));
    }

    public function testIssueNullRefreshTokenUnauthorizedClient(): void
    {
        $client = $this->getMockBuilder(ClientEntity::class)->getMock();
        $client
            ->expects(self::once())
            ->method('supportsGrantType')
            ->with('refresh_token')
            ->willReturn(false);

        $refreshTokenRepoMock = $this->getMockBuilder(RefreshTokenRepositoryInterface::class)->getMock();
        $refreshTokenRepoMock->expects(self::never())->method('getNewRefreshToken');

        $grantMock = $this->getMockBuilder(AbstractGrant::class)
            ->onlyMethods(['getIdentifier', 'respondToAccessTokenRequest'])
            ->getMock();
        $grantMock->setRefreshTokenTTL(new DateInterval('PT1M'));
        $grantMock->setRefreshTokenRepository($refreshTokenRepoMock);

        $abstractGrantReflection = new ReflectionClass($grantMock);
        $issueRefreshTokenMethod = $abstractGrantReflection->getMethod('issueRefreshToken');

        $accessToken = new AccessTokenEntity();
        $accessToken->setClient($client);

        self::assertNull($issueRefreshTokenMethod->invoke($grantMock, $accessToken));
    }

    public function testIssueAccessToken(): void
    {
        $accessTokenRepoMock = $this->getMockBuilder(AccessTokenRepositoryInterface::class)->getMock();
        $accessTokenRepoMock->method('getNewToken')->willReturn(new AccessTokenEntity());

        $grantMock = $this->getMockBuilder(AbstractGrant::class)
            ->onlyMethods(['getIdentifier', 'respondToAccessTokenRequest'])
            ->getMock();
        $grantMock->setPrivateKey(new CryptKey('file://' . __DIR__ . '/../Stubs/private.key'));
        $grantMock->setAccessTokenRepository($accessTokenRepoMock);

        $abstractGrantReflection = new ReflectionClass($grantMock);
        $issueAccessTokenMethod = $abstractGrantReflection->getMethod('issueAccessToken');

        /** @var AccessTokenEntityInterface $accessToken */
        $accessToken = $issueAccessTokenMethod->invoke(
            $grantMock,
            new DateInterval('PT1H'),
            new ClientEntity(),
            123,
            [new ScopeEntity()]
        );

        self::assertNotEmpty($accessToken->getIdentifier());
    }

    public function testIssueAuthCode(): void
    {
        $authCodeRepoMock = $this->getMockBuilder(AuthCodeRepositoryInterface::class)->getMock();
        $authCodeRepoMock->expects(self::once())->method('getNewAuthCode')->willReturn(new AuthCodeEntity());

        $grantMock = $this->getMockBuilder(AbstractGrant::class)
            ->onlyMethods(['getIdentifier', 'respondToAccessTokenRequest'])
            ->getMock();
        $grantMock->setAuthCodeRepository($authCodeRepoMock);

        $abstractGrantReflection = new ReflectionClass($grantMock);
        $issueAuthCodeMethod = $abstractGrantReflection->getMethod('issueAuthCode');

        $scope = new ScopeEntity();
        $scope->setIdentifier('scopeId');

        self::assertInstanceOf(
            AuthCodeEntityInterface::class,
            $issueAuthCodeMethod->invoke(
                $grantMock,
                new DateInterval('PT1H'),
                new ClientEntity(),
                123,
                'http://foo/bar',
                [$scope]
            )
        );
    }

    public function testGetCookieParameter(): void
    {
        $grantMock = $this->getMockBuilder(AbstractGrant::class)
            ->onlyMethods(['getIdentifier', 'respondToAccessTokenRequest'])
            ->getMock();

        $abstractGrantReflection = new ReflectionClass($grantMock);
        $method = $abstractGrantReflection->getMethod('getCookieParameter');

        $serverRequest = (new ServerRequest())->withCookieParams([
            'foo' => 'bar',
        ]);

        self::assertEquals('bar', $method->invoke($grantMock, 'foo', $serverRequest));
        self::assertEquals('foo', $method->invoke($grantMock, 'bar', $serverRequest, 'foo'));
    }

    public function testGetQueryStringParameter(): void
    {
        $grantMock = $this->getMockBuilder(AbstractGrant::class)
            ->onlyMethods(['getIdentifier', 'respondToAccessTokenRequest'])
            ->getMock();

        $abstractGrantReflection = new ReflectionClass($grantMock);
        $method = $abstractGrantReflection->getMethod('getQueryStringParameter');

        $serverRequest = (new ServerRequest())->withQueryParams([
            'foo' => 'bar',
        ]);

        self::assertEquals('bar', $method->invoke($grantMock, 'foo', $serverRequest));
        self::assertEquals('foo', $method->invoke($grantMock, 'bar', $serverRequest, 'foo'));
    }

    public function testValidateScopes(): void
    {
        $scope = new ScopeEntity();
        $scopeRepositoryMock = $this->getMockBuilder(ScopeRepositoryInterface::class)->getMock();
        $scopeRepositoryMock->expects(self::exactly(3))->method('getScopeEntityByIdentifier')->willReturn($scope);

        $grantMock = $this->getMockBuilder(AbstractGrant::class)
            ->onlyMethods(['getIdentifier', 'respondToAccessTokenRequest'])
            ->getMock();
        $grantMock->setScopeRepository($scopeRepositoryMock);

        self::assertEquals([$scope, $scope, $scope], $grantMock->validateScopes('basic  test 0    '));
    }

    public function testValidateScopesBadScope(): void
    {
        $scopeRepositoryMock = $this->getMockBuilder(ScopeRepositoryInterface::class)->getMock();
        $scopeRepositoryMock->method('getScopeEntityByIdentifier')->willReturn(null);

        $grantMock = $this->getMockBuilder(AbstractGrant::class)
            ->onlyMethods(['getIdentifier', 'respondToAccessTokenRequest'])
            ->getMock();
        $grantMock->setScopeRepository($scopeRepositoryMock);

        $this->expectException(OAuthServerException::class);

        $grantMock->validateScopes('basic   ');
    }

    /**
     * @return array<string, array{string|array<array-key, mixed>}>
     */
    public static function malformedScopeProvider(): array
    {
        return [
            'quote'                    => ['a"b'],
            'backslash'                => ['a\\b'],
            'tab'                      => ["a\tb"],
            'line feed'                => ["a\nb"],
            'NUL byte'                 => ["a\0b"],
            'DEL'                      => ["a\x7Fb"],
            'not ASCII'                => ['réad'],
            'invalid UTF-8'            => ["a\xFFb"],
            'second scope'             => ['basic a"b'],
            'trailing line feed'       => [["basic\n"]],
            'space in an array entry'  => [['basic test']],
            'empty array entry'        => [['']],
            'array entry is an array'  => [[['basic']]],
            'array entry is null'      => [[null]],
            'array entry is a number'  => [[1]],
            'array entry is an object' => [[(object) ['identifier' => 'basic']]],
        ];
    }

    /**
     * @param string|array<array-key, mixed> $scopes
     */
    #[DataProvider('malformedScopeProvider')]
    public function testValidateScopesMalformedScope(string|array $scopes): void
    {
        $scope = new ScopeEntity();
        $scope->setIdentifier('basic');

        // Like a database that is not exact about the scope it is asked for
        $scopeRepositoryMock = $this->getMockBuilder(ScopeRepositoryInterface::class)->getMock();
        $scopeRepositoryMock
            ->expects($scopes === 'basic a"b' ? self::once() : self::never())
            ->method('getScopeEntityByIdentifier')
            ->willReturn($scope);

        $grantMock = $this->getMockBuilder(AbstractGrant::class)
            ->onlyMethods(['getIdentifier', 'respondToAccessTokenRequest'])
            ->getMock();
        $grantMock->setScopeRepository($scopeRepositoryMock);

        try {
            $grantMock->validateScopes($scopes, 'https://client.example/cb?state=foo');
            self::fail('The scope was accepted');
        } catch (OAuthServerException $e) {
            self::assertSame('invalid_scope', $e->getErrorType());
            self::assertSame('https://client.example/cb?state=foo', $e->getRedirectUri());

            $location = $e->generateHttpResponse(new Response())->getHeaderLine('Location');
            self::assertMatchesRegularExpression('/^[\x21-\x7E]+$/D', $location);
            self::assertStringStartsWith('https://client.example/cb?state=foo&error=invalid_scope&', $location);
        }
    }

    public function testValidateScopesEveryAllowedCharacter(): void
    {
        $identifier = '';

        foreach ([0x21, ...range(0x23, 0x5B), ...range(0x5D, 0x7E)] as $character) {
            $identifier .= chr($character);
        }

        $scope = new ScopeEntity();
        $scopeRepositoryMock = $this->getMockBuilder(ScopeRepositoryInterface::class)->getMock();
        $scopeRepositoryMock
            ->expects(self::exactly(2))
            ->method('getScopeEntityByIdentifier')
            ->with($identifier)
            ->willReturn($scope);

        $grantMock = $this->getMockBuilder(AbstractGrant::class)
            ->onlyMethods(['getIdentifier', 'respondToAccessTokenRequest'])
            ->getMock();
        $grantMock->setScopeRepository($scopeRepositoryMock);

        self::assertSame([$scope], $grantMock->validateScopes($identifier));
        self::assertSame([$scope], $grantMock->validateScopes([$identifier]));
    }

    public function testGenerateUniqueIdentifier(): void
    {
        $grantMock = $this->getMockBuilder(AbstractGrant::class)
            ->onlyMethods(['getIdentifier', 'respondToAccessTokenRequest'])
            ->getMock();

        $abstractGrantReflection = new ReflectionClass($grantMock);
        $method = $abstractGrantReflection->getMethod('generateUniqueIdentifier');

        self::assertIsString($method->invoke($grantMock));
    }

    public function testCanRespondToAuthorizationRequest(): void
    {
        $grantMock = $this->getMockBuilder(AbstractGrant::class)
            ->onlyMethods(['getIdentifier', 'respondToAccessTokenRequest'])
            ->getMock();
        self::assertFalse($grantMock->canRespondToAuthorizationRequest(new ServerRequest()));
    }

    public function testValidateAuthorizationRequest(): void
    {
        $grantMock = $this->getMockBuilder(AbstractGrant::class)
            ->onlyMethods(['getIdentifier', 'respondToAccessTokenRequest'])
            ->getMock();

        $this->expectException(LogicException::class);

        $grantMock->validateAuthorizationRequest(new ServerRequest());
    }

    public function testCompleteAuthorizationRequest(): void
    {
        $grantMock = $this->getMockBuilder(AbstractGrant::class)
            ->onlyMethods(['getIdentifier', 'respondToAccessTokenRequest'])
            ->getMock();

        $this->expectException(LogicException::class);

        $grantMock->completeAuthorizationRequest(new AuthorizationRequest());
    }

    public function testUnauthorizedClient(): void
    {
        $client = $this->getMockBuilder(ClientEntity::class)->getMock();
        $client->method('supportsGrantType')->willReturn(false);

        $clientRepositoryMock = $this->getMockBuilder(ClientRepositoryInterface::class)->getMock();
        $clientRepositoryMock
            ->expects(self::once())
            ->method('getClientEntity')
            ->with('foo')
            ->willReturn($client);

        $grantMock = $this->getMockBuilder(AbstractGrant::class)
            ->onlyMethods(['getIdentifier', 'respondToAccessTokenRequest'])
            ->getMock();
        $grantMock->setClientRepository($clientRepositoryMock);

        $abstractGrantReflection = new ReflectionClass($grantMock);

        $getClientEntityOrFailMethod = $abstractGrantReflection->getMethod('getClientEntityOrFail');

        $this->expectException(OAuthServerException::class);

        $getClientEntityOrFailMethod->invoke($grantMock, 'foo', new ServerRequest());
    }
}
