<?php

declare(strict_types=1);

namespace LeagueTests\Grant;

use DateInterval;
use DateTimeImmutable;
use Laminas\Diactoros\Response;
use Laminas\Diactoros\ServerRequest;
use League\OAuth2\Server\AuthorizationServer;
use League\OAuth2\Server\CryptKey;
use League\OAuth2\Server\Entities\RefreshTokenEntityInterface;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\Grant\DeviceCodeGrant;
use League\OAuth2\Server\Repositories\AccessTokenRepositoryInterface;
use League\OAuth2\Server\Repositories\ClientRepositoryInterface;
use League\OAuth2\Server\Repositories\DeviceCodeClaimRepositoryInterface;
use League\OAuth2\Server\Repositories\DeviceCodeRepositoryInterface;
use League\OAuth2\Server\Repositories\RefreshTokenRepositoryInterface;
use League\OAuth2\Server\Repositories\ScopeRepositoryInterface;
use League\OAuth2\Server\RequestAccessTokenEvent;
use League\OAuth2\Server\RequestEvent;
use League\OAuth2\Server\RequestRefreshTokenEvent;
use LeagueTests\Stubs\AccessTokenEntity;
use LeagueTests\Stubs\ClientEntity;
use LeagueTests\Stubs\DeviceCodeEntity;
use LeagueTests\Stubs\RefreshTokenEntity;
use LeagueTests\Stubs\ScopeEntity;
use LeagueTests\Stubs\StubResponseType;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;

use function base64_encode;
use function random_bytes;
use function uniqid;

class DeviceCodeGrantTest extends TestCase
{
    private const DEFAULT_SCOPE = 'basic';
    private const INTERVAL_RATE = 10;

    public function testGetIdentifier(): void
    {
        $deviceCodeRepositoryMock = $this->getMockBuilder(DeviceCodeRepositoryInterface::class)->getMock();
        $refreshTokenRepositoryMock = $this->getMockBuilder(RefreshTokenRepositoryInterface::class)->getMock();

        $grant = new DeviceCodeGrant(
            $deviceCodeRepositoryMock,
            $refreshTokenRepositoryMock,
            new DateInterval('PT10M'),
            'http://foo/bar'
        );

        $this::assertEquals('urn:ietf:params:oauth:grant-type:device_code', $grant->getIdentifier());
    }

    public function testCanRespondToDeviceAuthorizationRequest(): void
    {
        $grant = new DeviceCodeGrant(
            $this->getMockBuilder(DeviceCodeRepositoryInterface::class)->getMock(),
            $this->getMockBuilder(RefreshTokenRepositoryInterface::class)->getMock(),
            new DateInterval('PT10M'),
            'http://foo/bar'
        );

        $request = (new ServerRequest())->withParsedBody([
            'client_id' => 'foo',
            'scope' => 'basic',
        ]);

        $this::assertTrue($grant->canRespondToDeviceAuthorizationRequest($request));
    }

    public function testRespondToDeviceAuthorizationRequest(): void
    {
        $client = new ClientEntity();
        $client->setIdentifier('foo');

        $clientRepositoryMock = $this->getMockBuilder(ClientRepositoryInterface::class)->getMock();
        $clientRepositoryMock->method('getClientEntity')->willReturn($client);

        $deviceCodeRepository = $this->getMockBuilder(DeviceCodeRepositoryInterface::class)->getMock();
        $deviceCodeRepository->method('getNewDeviceCode')->willReturn(new DeviceCodeEntity());

        $scope = new ScopeEntity();
        $scope->setIdentifier('basic');
        $scopeRepositoryMock = $this->getMockBuilder(ScopeRepositoryInterface::class)->getMock();
        $scopeRepositoryMock->method('getScopeEntityByIdentifier')->willReturn($scope);

        $grant = new DeviceCodeGrant(
            $deviceCodeRepository,
            $this->getMockBuilder(RefreshTokenRepositoryInterface::class)->getMock(),
            new DateInterval('PT10M'),
            'http://foo/bar'
        );

        $grant->setClientRepository($clientRepositoryMock);
        $grant->setDefaultScope(self::DEFAULT_SCOPE);
        $grant->setScopeRepository($scopeRepositoryMock);

        $request = (new ServerRequest())->withParsedBody([
            'client_id' => 'foo',
            'scope' => 'basic',
        ]);

        $deviceCodeResponse = $grant->respondToDeviceAuthorizationRequest($request);

        $responseJson = json_decode($deviceCodeResponse->generateHttpResponse(new Response())->getBody()->__toString());

        self::assertObjectHasProperty('device_code', $responseJson);
        self::assertObjectHasProperty('user_code', $responseJson);
        self::assertObjectHasProperty('verification_uri', $responseJson);
        self::assertEquals('http://foo/bar', $responseJson->verification_uri);
    }

    public function testRespondToDeviceAuthorizationRequestWithVerificationUriComplete(): void
    {
        $client = new ClientEntity();
        $client->setIdentifier('foo');

        $clientRepositoryMock = $this->getMockBuilder(ClientRepositoryInterface::class)->getMock();
        $clientRepositoryMock->method('getClientEntity')->willReturn($client);

        $deviceCodeRepository = $this->getMockBuilder(DeviceCodeRepositoryInterface::class)->getMock();
        $deviceCodeRepository->method('getNewDeviceCode')->willReturn(new DeviceCodeEntity());

        $scope = new ScopeEntity();
        $scope->setIdentifier('basic');
        $scopeRepositoryMock = $this->getMockBuilder(ScopeRepositoryInterface::class)->getMock();
        $scopeRepositoryMock->method('getScopeEntityByIdentifier')->willReturn($scope);

        $grant = new DeviceCodeGrant(
            $deviceCodeRepository,
            $this->getMockBuilder(RefreshTokenRepositoryInterface::class)->getMock(),
            new DateInterval('PT10M'),
            'http://foo/bar'
        );

        $grant->setIncludeVerificationUriComplete(true);

        $grant->setClientRepository($clientRepositoryMock);
        $grant->setDefaultScope(self::DEFAULT_SCOPE);
        $grant->setScopeRepository($scopeRepositoryMock);

        $request = (new ServerRequest())->withParsedBody([
            'client_id' => 'foo',
            'scope' => 'basic',
        ]);

        $deviceCodeResponse = $grant->respondToDeviceAuthorizationRequest($request);

        $responseJson = json_decode($deviceCodeResponse->generateHttpResponse(new Response())->getBody()->__toString());

        self::assertObjectHasProperty('device_code', $responseJson);
        self::assertObjectHasProperty('user_code', $responseJson);
        self::assertObjectHasProperty('verification_uri', $responseJson);
        self::assertObjectHasProperty('verification_uri_complete', $responseJson);
        self::assertEquals('http://foo/bar', $responseJson->verification_uri);
        self::assertEquals('http://foo/bar?user_code=' . $responseJson->user_code, $responseJson->verification_uri_complete);
    }

    public function testValidateDeviceAuthorizationRequestMissingClient(): void
    {
        $client = new ClientEntity();
        $client->setIdentifier('foo');

        $clientRepositoryMock = $this->getMockBuilder(ClientRepositoryInterface::class)->getMock();
        $clientRepositoryMock->method('getClientEntity')->willReturn($client);

        $scope = new ScopeEntity();
        $scopeRepositoryMock = $this->getMockBuilder(ScopeRepositoryInterface::class)->getMock();
        $scopeRepositoryMock->method('getScopeEntityByIdentifier')->willReturn($scope);

        $grant = new DeviceCodeGrant(
            $this->getMockBuilder(DeviceCodeRepositoryInterface::class)->getMock(),
            $this->getMockBuilder(RefreshTokenRepositoryInterface::class)->getMock(),
            new DateInterval('PT10M'),
            'http://foo/bar'
        );
        $grant->setClientRepository($clientRepositoryMock);
        $grant->setScopeRepository($scopeRepositoryMock);
        $grant->setDefaultScope(self::DEFAULT_SCOPE);

        $request = (new ServerRequest())->withParsedBody([
            'scope' => 'basic',
        ]);

        $this->expectException(OAuthServerException::class);

        $grant->respondToDeviceAuthorizationRequest($request);
    }

    public function testValidateDeviceAuthorizationRequestEmptyScope(): void
    {
        $client = new ClientEntity();
        $client->setIdentifier('foo');

        $clientRepositoryMock = $this->getMockBuilder(ClientRepositoryInterface::class)->getMock();
        $clientRepositoryMock->method('getClientEntity')->willReturn($client);

        $scope = new ScopeEntity();
        $scopeRepositoryMock = $this->getMockBuilder(ScopeRepositoryInterface::class)->getMock();
        $scopeRepositoryMock->method('getScopeEntityByIdentifier')->willReturn($scope);

        $grant = new DeviceCodeGrant(
            $this->getMockBuilder(DeviceCodeRepositoryInterface::class)->getMock(),
            $this->getMockBuilder(RefreshTokenRepositoryInterface::class)->getMock(),
            new DateInterval('PT10M'),
            'http://foo/bar'
        );

        $grant->setClientRepository($clientRepositoryMock);
        $grant->setScopeRepository($scopeRepositoryMock);

        $request = (new ServerRequest())->withParsedBody([
            'scope' => '',
        ]);

        $this->expectException(OAuthServerException::class);

        $grant->respondToDeviceAuthorizationRequest($request);
    }

    public function testValidateDeviceAuthorizationRequestClientMismatch(): void
    {
        $clientRepositoryMock = $this->getMockBuilder(ClientRepositoryInterface::class)->getMock();
        $clientRepositoryMock->method('getClientEntity')->willReturn(null);

        $scope = new ScopeEntity();
        $scopeRepositoryMock = $this->getMockBuilder(ScopeRepositoryInterface::class)->getMock();
        $scopeRepositoryMock->method('getScopeEntityByIdentifier')->willReturn($scope);

        $grant = new DeviceCodeGrant(
            $this->getMockBuilder(DeviceCodeRepositoryInterface::class)->getMock(),
            $this->getMockBuilder(RefreshTokenRepositoryInterface::class)->getMock(),
            new DateInterval('PT10M'),
            'http://foo/bar'
        );
        $grant->setClientRepository($clientRepositoryMock);
        $grant->setScopeRepository($scopeRepositoryMock);
        $grant->setDefaultScope(self::DEFAULT_SCOPE);

        $request = (new ServerRequest())->withParsedBody([
            'client_id' => 'bar',
            'scope' => 'basic',
        ]);

        $this->expectException(OAuthServerException::class);

        $grant->respondToDeviceAuthorizationRequest($request);
    }

    public function testCompleteDeviceAuthorizationRequest(): void
    {
        $deviceCode = new DeviceCodeEntity();
        $deviceCode->setIdentifier('deviceCodeEntityIdentifier');
        $deviceCode->setUserCode('foo');

        $deviceCodeRepository = $this->getMockBuilder(DeviceCodeRepositoryInterface::class)->getMock();
        $deviceCodeRepository->method('getDeviceCodeEntityByDeviceCode')->willReturn($deviceCode);

        $grant = new DeviceCodeGrant(
            $deviceCodeRepository,
            $this->getMockBuilder(RefreshTokenRepositoryInterface::class)->getMock(),
            new DateInterval('PT10M'),
            'http://foo/bar',
        );

        $grant->completeDeviceAuthorizationRequest($deviceCode->getIdentifier(), 'userId', true);

        $this::assertEquals('userId', $deviceCode->getUserIdentifier());
    }

    public function testDeviceAuthorizationResponse(): void
    {
        $client = new ClientEntity();
        $client->setIdentifier('clientId');
        $client->setConfidential();
        $client->setRedirectUri('http://foo/bar');

        $clientRepository = $this->getMockBuilder(ClientRepositoryInterface::class)->getMock();
        $clientRepository->method('getClientEntity')->willReturn($client);

        $scopeEntity = new ScopeEntity();
        $scopeEntity->setIdentifier('basic');
        $scopeRepositoryMock = $this->getMockBuilder(ScopeRepositoryInterface::class)->getMock();
        $scopeRepositoryMock->method('getScopeEntityByIdentifier')->willReturn($scopeEntity);
        $scopeRepositoryMock->method('finalizeScopes')->willReturnArgument(0);

        $accessRepositoryMock = $this->getMockBuilder(AccessTokenRepositoryInterface::class)->getMock();
        $accessRepositoryMock->method('getNewToken')->willReturn(new AccessTokenEntity());

        $deviceCodeRepository = $this->getMockBuilder(DeviceCodeRepositoryInterface::class)->getMock();
        $deviceCodeRepository->method('getNewDeviceCode')->willReturn(new DeviceCodeEntity());

        $server = new AuthorizationServer(
            $clientRepository,
            $accessRepositoryMock,
            $scopeRepositoryMock,
            'file://' . __DIR__ . '/../Stubs/private.key',
            base64_encode(random_bytes(36)),
            new StubResponseType()
        );

        $server->setDefaultScope(self::DEFAULT_SCOPE);

        $serverRequest = (new ServerRequest())->withParsedBody([
           'client_id'     => 'foo',
        ]);

        $deviceCodeGrant = new DeviceCodeGrant(
            $deviceCodeRepository,
            $this->getMockBuilder(RefreshTokenRepositoryInterface::class)->getMock(),
            new DateInterval('PT10M'),
            'http://foo/bar'
        );

        $server->enableGrantType($deviceCodeGrant);

        $response = $server->respondToDeviceAuthorizationRequest($serverRequest, new Response());

        $responseObject = json_decode($response->getBody()->__toString());

        $this::assertObjectHasProperty('device_code', $responseObject);
        $this::assertObjectHasProperty('user_code', $responseObject);
        $this::assertObjectHasProperty('verification_uri', $responseObject);
        $this::assertObjectHasProperty('expires_in', $responseObject);
    }

    public function testRespondToAccessTokenRequest(): void
    {
        $client = new ClientEntity();
        $client->setIdentifier('foo');
        $clientRepositoryMock = $this->getMockBuilder(ClientRepositoryInterface::class)->getMock();
        $clientRepositoryMock->method('getClientEntity')->willReturn($client);
        $clientRepositoryMock->method('validateClient')->willReturn(true);

        $scope = new ScopeEntity();
        $scope->setIdentifier('foo');

        $deviceCodeRepositoryMock = $this->getMockBuilder(DeviceCodeRepositoryInterface::class)->getMock();
        $deviceCodeEntity = new DeviceCodeEntity();

        $deviceCodeEntity->setUserIdentifier('baz');
        $deviceCodeEntity->setIdentifier('deviceCodeEntityIdentifier');
        $deviceCodeEntity->setUserCode('123456');
        $deviceCodeEntity->setExpiryDateTime(new DateTimeImmutable('+1 hour'));
        $deviceCodeEntity->setClient($client);
        $deviceCodeEntity->addScope($scope);

        $deviceCodeRepositoryMock->expects(self::atLeast(1))->method('getDeviceCodeEntityByDeviceCode')
            ->with($deviceCodeEntity->getIdentifier())
            ->willReturn($deviceCodeEntity);

        $accessTokenEntity = new AccessTokenEntity();
        $accessTokenEntity->setClient($client);
        $accessTokenEntity->addScope($scope);

        $accessTokenRepositoryMock = $this->getMockBuilder(AccessTokenRepositoryInterface::class)->getMock();
        $accessTokenRepositoryMock->expects(self::once())->method('getNewToken')
            ->with($client, $deviceCodeEntity->getScopes(), $deviceCodeEntity->getUserIdentifier())
            ->willReturn($accessTokenEntity);
        $accessTokenRepositoryMock->method('persistNewAccessToken')->willReturnSelf();

        $refreshTokenRepositoryMock = $this->getMockBuilder(RefreshTokenRepositoryInterface::class)->getMock();
        $refreshTokenRepositoryMock->method('persistNewRefreshToken')->willReturnSelf();
        $refreshTokenRepositoryMock->method('getNewRefreshToken')->willReturn(new RefreshTokenEntity());

        $scopeRepositoryMock = $this->getMockBuilder(ScopeRepositoryInterface::class)->getMock();
        $scopeRepositoryMock->expects(self::never())->method('getScopeEntityByIdentifier');
        $scopeRepositoryMock->method('finalizeScopes')->willReturnArgument(0);

        $grant = new DeviceCodeGrant(
            $deviceCodeRepositoryMock,
            $refreshTokenRepositoryMock,
            new DateInterval('PT10M'),
            'http://foo/bar'
        );

        $grant->setClientRepository($clientRepositoryMock);
        $grant->setAccessTokenRepository($accessTokenRepositoryMock);
        $grant->setScopeRepository($scopeRepositoryMock);
        $grant->setDefaultScope(self::DEFAULT_SCOPE);
        $grant->setPrivateKey(new CryptKey('file://' . __DIR__ . '/../Stubs/private.key'));

        $grant->completeDeviceAuthorizationRequest($deviceCodeEntity->getIdentifier(), 'baz', true);

        $accessTokenEventEmitted = false;
        $refreshTokenEventEmitted = false;

        $grant->getListenerRegistry()->subscribeTo(
            RequestEvent::ACCESS_TOKEN_ISSUED,
            function ($event) use (&$accessTokenEventEmitted): void {
                self::assertInstanceOf(RequestAccessTokenEvent::class, $event);

                $accessTokenEventEmitted = true;
            }
        );

        $grant->getListenerRegistry()->subscribeTo(
            RequestEvent::REFRESH_TOKEN_ISSUED,
            function ($event) use (&$refreshTokenEventEmitted): void {
                self::assertInstanceOf(RequestRefreshTokenEvent::class, $event);

                $refreshTokenEventEmitted = true;
            }
        );

        $serverRequest = (new ServerRequest())->withParsedBody([
            'grant_type' => 'urn:ietf:params:oauth:grant-type:device_code',
            'device_code'   => $deviceCodeEntity->getIdentifier(),
            'client_id'     => 'foo',
        ]);

        $responseType = new StubResponseType();
        $grant->respondToAccessTokenRequest($serverRequest, $responseType, new DateInterval('PT5M'));

        $this::assertInstanceOf(RefreshTokenEntityInterface::class, $responseType->getRefreshToken());
        $this::assertSame([$scope], $responseType->getAccessToken()->getScopes());

        if (!$accessTokenEventEmitted) {
            self::fail('Access token issued event is not emitted.');
        }

        if (!$refreshTokenEventEmitted) {
            self::fail('Refresh token issued event is not emitted.');
        }
    }

    public function testRespondToRequestMissingClient(): void
    {
        $clientRepositoryMock = $this->getMockBuilder(ClientRepositoryInterface::class)->getMock();
        $clientRepositoryMock->method('getClientEntity')->willReturn(null);

        $accessTokenRepositoryMock = $this->getMockBuilder(AccessTokenRepositoryInterface::class)->getMock();
        $deviceCodeRepositoryMock = $this->getMockBuilder(DeviceCodeRepositoryInterface::class)->getMock();
        $refreshTokenRepositoryMock = $this->getMockBuilder(RefreshTokenRepositoryInterface::class)->getMock();

        $grant = new DeviceCodeGrant(
            $deviceCodeRepositoryMock,
            $refreshTokenRepositoryMock,
            new DateInterval('PT10M'),
            'http://foo/bar'
        );

        $grant->setClientRepository($clientRepositoryMock);
        $grant->setAccessTokenRepository($accessTokenRepositoryMock);

        $serverRequest = (new ServerRequest())->withQueryParams([
            'device_code' => uniqid(),
        ]);

        $responseType = new StubResponseType();

        $this->expectException(OAuthServerException::class);

        $grant->respondToAccessTokenRequest($serverRequest, $responseType, new DateInterval('PT5M'));
    }

    public function testDeviceCodeIsClaimedOnce(): void
    {
        $client = new ClientEntity();
        $client->setIdentifier('foo');
        $clientRepository = $this->createMock(ClientRepositoryInterface::class);
        $clientRepository->method('getClientEntity')->willReturn($client);

        $deviceCode = new DeviceCodeEntity();
        $deviceCode->setIdentifier('code');
        $deviceCode->setExpiryDateTime(new DateTimeImmutable('+1 hour'));
        $deviceCode->setClient($client);

        // Concurrent requests: both see an unused code, but only one of them can claim it
        /** @var DeviceCodeClaimRepositoryInterface&DeviceCodeRepositoryInterface&MockObject $deviceCodeRepository */
        $deviceCodeRepository = $this->createMockForIntersectionOfInterfaces([
            DeviceCodeRepositoryInterface::class,
            DeviceCodeClaimRepositoryInterface::class,
        ]);
        $deviceCodeRepository->method('getDeviceCodeEntityByDeviceCode')->willReturn($deviceCode);
        $deviceCodeRepository->method('isDeviceCodeRevoked')->willReturn(false);
        $deviceCodeRepository->expects(self::exactly(2))
            ->method('claimDeviceCode')
            ->with('code')
            ->willReturnOnConsecutiveCalls(true, false);

        $accessToken = new AccessTokenEntity();
        $accessToken->setClient($client);
        $accessTokenRepository = $this->createMock(AccessTokenRepositoryInterface::class);
        $accessTokenRepository->method('getNewToken')->willReturn($accessToken);
        $accessTokenRepository->expects(self::once())->method('persistNewAccessToken');

        $scopeRepository = $this->createMock(ScopeRepositoryInterface::class);
        $scopeRepository->method('finalizeScopes')->willReturnArgument(0);

        $grant = new DeviceCodeGrant(
            $deviceCodeRepository,
            $this->createMock(RefreshTokenRepositoryInterface::class),
            new DateInterval('PT10M'),
            'https://example.com/device'
        );
        $grant->setClientRepository($clientRepository);
        $grant->setAccessTokenRepository($accessTokenRepository);
        $grant->setScopeRepository($scopeRepository);
        $grant->setPrivateKey(new CryptKey('file://' . __DIR__ . '/../Stubs/private.key'));

        $request = (new ServerRequest())->withParsedBody(['device_code' => 'code', 'client_id' => 'foo']);

        // A pending code is not used up by polling
        try {
            $grant->respondToAccessTokenRequest($request, new StubResponseType(), new DateInterval('PT5M'));
            self::fail('The code was not pending');
        } catch (OAuthServerException $exception) {
            self::assertSame('authorization_pending', $exception->getErrorType());
        }

        $deviceCode->setUserIdentifier('user');
        $deviceCode->setUserApproved(true);
        $grant->respondToAccessTokenRequest($request, new StubResponseType(), new DateInterval('PT5M'));

        $this->expectExceptionObject(OAuthServerException::invalidRequest('device_code', 'Device code has been revoked'));

        $grant->respondToAccessTokenRequest($request, new StubResponseType(), new DateInterval('PT5M'));
    }

    public function testRespondToRequestMissingDeviceCode(): void
    {
        $client = new ClientEntity();
        $client->setIdentifier('foo');
        $clientRepositoryMock = $this->getMockBuilder(ClientRepositoryInterface::class)->getMock();
        $clientRepositoryMock->method('getClientEntity')->willReturn($client);
        $clientRepositoryMock->method('validateClient')->willReturn(true);

        $refreshTokenRepositoryMock = $this->getMockBuilder(RefreshTokenRepositoryInterface::class)->getMock();
        $refreshTokenRepositoryMock->method('persistNewRefreshToken')->willReturnSelf();
        $refreshTokenRepositoryMock->method('getNewRefreshToken')->willReturn(new RefreshTokenEntity());

        $deviceCodeRepositoryMock = $this->getMockBuilder(DeviceCodeRepositoryInterface::class)->getMock();
        $deviceCodeEntity = new DeviceCodeEntity();
        $deviceCodeEntity->setUserIdentifier('baz');
        $deviceCodeRepositoryMock->method('getDeviceCodeEntityByDeviceCode')->willReturn($deviceCodeEntity);

        $scopeRepositoryMock = $this->getMockBuilder(ScopeRepositoryInterface::class)->getMock();
        $scopeRepositoryMock->expects(self::never())->method('getScopeEntityByIdentifier');
        $scopeRepositoryMock->method('finalizeScopes')->willReturnArgument(0);

        $grant = new DeviceCodeGrant(
            $deviceCodeRepositoryMock,
            $refreshTokenRepositoryMock,
            new DateInterval('PT10M'),
            'http://foo/bar'
        );

        $grant->setClientRepository($clientRepositoryMock);
        $grant->setScopeRepository($scopeRepositoryMock);
        $grant->setDefaultScope(self::DEFAULT_SCOPE);
        $grant->setPrivateKey(new CryptKey('file://' . __DIR__ . '/../Stubs/private.key'));

        $serverRequest = (new ServerRequest())->withParsedBody([
            'client_id' => 'foo',
        ]);

        $responseType = new StubResponseType();

        $this->expectException(OAuthServerException::class);
        $this->expectExceptionCode(3);

        $grant->respondToAccessTokenRequest($serverRequest, $responseType, new DateInterval('PT5M'));
    }

    public function testIssueSlowDownError(): void
    {
        $client = new ClientEntity();
        $client->setIdentifier('foo');
        $clientRepositoryMock = $this->getMockBuilder(ClientRepositoryInterface::class)->getMock();
        $clientRepositoryMock->method('getClientEntity')->willReturn($client);
        $clientRepositoryMock->method('validateClient')->willReturn(true);

        $refreshTokenRepositoryMock = $this->getMockBuilder(RefreshTokenRepositoryInterface::class)->getMock();
        $refreshTokenRepositoryMock->method('persistNewRefreshToken')->willReturnSelf();
        $refreshTokenRepositoryMock->method('getNewRefreshToken')->willReturn(new RefreshTokenEntity());

        $deviceCodeRepositoryMock = $this->getMockBuilder(DeviceCodeRepositoryInterface::class)->getMock();
        $deviceCodeEntity = new DeviceCodeEntity();
        $deviceCodeEntity->setLastPolledAt(new DateTimeImmutable());
        $deviceCodeEntity->setExpiryDateTime(new DateTimeImmutable('+1 hour'));
        $deviceCodeEntity->setClient($client);
        $deviceCodeRepositoryMock->method('getDeviceCodeEntityByDeviceCode')->willReturn($deviceCodeEntity);

        $scopeRepositoryMock = $this->getMockBuilder(ScopeRepositoryInterface::class)->getMock();
        $scopeRepositoryMock->expects(self::never())->method('getScopeEntityByIdentifier');
        $scopeRepositoryMock->method('finalizeScopes')->willReturnArgument(0);

        $grant = new DeviceCodeGrant(
            $deviceCodeRepositoryMock,
            $refreshTokenRepositoryMock,
            new DateInterval('PT10M'),
            'http://foo/bar'
        );

        $grant->setClientRepository($clientRepositoryMock);
        $grant->setScopeRepository($scopeRepositoryMock);
        $grant->setDefaultScope(self::DEFAULT_SCOPE);
        $grant->setPrivateKey(new CryptKey('file://' . __DIR__ . '/../Stubs/private.key'));

        $serverRequest = (new ServerRequest())->withParsedBody([
            'client_id'     => 'foo',
            'device_code'   => uniqid(),
        ]);

        $responseType = new StubResponseType();

        $this->expectException(OAuthServerException::class);
        $this->expectExceptionCode(13);

        $grant->respondToAccessTokenRequest($serverRequest, $responseType, new DateInterval('PT5M'));
    }

    public function testIssueAuthorizationPendingError(): void
    {
        $client = new ClientEntity();
        $client->setIdentifier('foo');
        $clientRepositoryMock = $this->getMockBuilder(ClientRepositoryInterface::class)->getMock();
        $clientRepositoryMock->method('getClientEntity')->willReturn($client);
        $clientRepositoryMock->method('validateClient')->willReturn(true);

        $refreshTokenRepositoryMock = $this->getMockBuilder(RefreshTokenRepositoryInterface::class)->getMock();
        $refreshTokenRepositoryMock->method('persistNewRefreshToken')->willReturnSelf();
        $refreshTokenRepositoryMock->method('getNewRefreshToken')->willReturn(new RefreshTokenEntity());

        $deviceCodeRepositoryMock = $this->getMockBuilder(DeviceCodeRepositoryInterface::class)->getMock();
        $deviceCodeEntity = new DeviceCodeEntity();
        $deviceCodeEntity->setExpiryDateTime(new DateTimeImmutable('+1 hour'));
        $deviceCodeEntity->setClient($client);
        $deviceCodeRepositoryMock->method('getDeviceCodeEntityByDeviceCode')->willReturn($deviceCodeEntity);

        $scopeRepositoryMock = $this->getMockBuilder(ScopeRepositoryInterface::class)->getMock();
        $scopeRepositoryMock->expects(self::never())->method('getScopeEntityByIdentifier');
        $scopeRepositoryMock->method('finalizeScopes')->willReturnArgument(0);

        $grant = new DeviceCodeGrant(
            $deviceCodeRepositoryMock,
            $refreshTokenRepositoryMock,
            new DateInterval('PT10M'),
            'http://foo/bar'
        );

        $grant->setClientRepository($clientRepositoryMock);
        $grant->setScopeRepository($scopeRepositoryMock);
        $grant->setDefaultScope(self::DEFAULT_SCOPE);
        $grant->setPrivateKey(new CryptKey('file://' . __DIR__ . '/../Stubs/private.key'));

        $serverRequest = (new ServerRequest())->withParsedBody([
            'client_id'     => 'foo',
            'device_code'   => uniqid(),
        ]);

        $responseType = new StubResponseType();

        $this->expectException(OAuthServerException::class);
        $this->expectExceptionCode(12);

        $grant->respondToAccessTokenRequest($serverRequest, $responseType, new DateInterval('PT5M'));
    }

    public function testIssueExpiredTokenError(): void
    {
        $client = new ClientEntity();
        $client->setIdentifier('foo');
        $clientRepositoryMock = $this->getMockBuilder(ClientRepositoryInterface::class)->getMock();
        $clientRepositoryMock->method('getClientEntity')->willReturn($client);
        $clientRepositoryMock->method('validateClient')->willReturn(true);

        $refreshTokenRepositoryMock = $this->getMockBuilder(RefreshTokenRepositoryInterface::class)->getMock();
        $refreshTokenRepositoryMock->method('persistNewRefreshToken')->willReturnSelf();
        $refreshTokenRepositoryMock->method('getNewRefreshToken')->willReturn(new RefreshTokenEntity());

        $deviceCodeRepositoryMock = $this->getMockBuilder(DeviceCodeRepositoryInterface::class)->getMock();
        $deviceCodeEntity = new DeviceCodeEntity();
        $deviceCodeEntity->setExpiryDateTime(new DateTimeImmutable('-1 hour'));
        $deviceCodeEntity->setClient($client);
        $deviceCodeRepositoryMock->method('getDeviceCodeEntityByDeviceCode')->willReturn($deviceCodeEntity);

        $scopeRepositoryMock = $this->getMockBuilder(ScopeRepositoryInterface::class)->getMock();
        $scopeRepositoryMock->expects(self::never())->method('getScopeEntityByIdentifier');
        $scopeRepositoryMock->method('finalizeScopes')->willReturnArgument(0);

        $grant = new DeviceCodeGrant(
            $deviceCodeRepositoryMock,
            $refreshTokenRepositoryMock,
            new DateInterval('PT10M'),
            'http://foo/bar'
        );

        $grant->setClientRepository($clientRepositoryMock);
        $grant->setScopeRepository($scopeRepositoryMock);
        $grant->setDefaultScope(self::DEFAULT_SCOPE);
        $grant->setPrivateKey(new CryptKey('file://' . __DIR__ . '/../Stubs/private.key'));

        $serverRequest = (new ServerRequest())->withParsedBody([
            'client_id'     => 'foo',
            'device_code'   => uniqid(),
        ]);

        $responseType = new StubResponseType();

        $this->expectException(OAuthServerException::class);
        $this->expectExceptionCode(11);

        $grant->respondToAccessTokenRequest($serverRequest, $responseType, new DateInterval('PT5M'));
    }

    public function testSettingDeviceCodeIntervalRate(): void
    {
        $client = new ClientEntity();
        $client->setIdentifier('foo');

        $clientRepositoryMock = $this->getMockBuilder(ClientRepositoryInterface::class)->getMock();
        $clientRepositoryMock->method('getClientEntity')->willReturn($client);

        $deviceCode = new DeviceCodeEntity();

        $deviceCodeRepository = $this->getMockBuilder(DeviceCodeRepositoryInterface::class)->getMock();
        $deviceCodeRepository->method('getNewDeviceCode')->willReturn($deviceCode);

        $scope = new ScopeEntity();
        $scope->setIdentifier('basic');
        $scopeRepositoryMock = $this->getMockBuilder(ScopeRepositoryInterface::class)->getMock();
        $scopeRepositoryMock->method('getScopeEntityByIdentifier')->willReturn($scope);

        $grant = new DeviceCodeGrant(
            $deviceCodeRepository,
            $this->getMockBuilder(RefreshTokenRepositoryInterface::class)->getMock(),
            new DateInterval('PT10M'),
            'http://foo/bar',
            self::INTERVAL_RATE
        );

        $grant->setClientRepository($clientRepositoryMock);
        $grant->setDefaultScope(self::DEFAULT_SCOPE);
        $grant->setScopeRepository($scopeRepositoryMock);
        $grant->setIntervalVisibility(true);

        $request = (new ServerRequest())->withParsedBody([
            'client_id' => 'foo',
            'scope' => 'basic',
        ]);

        $deviceCodeResponse = $grant
            ->respondToDeviceAuthorizationRequest($request)
            ->generateHttpResponse(new Response());

        $deviceCode = json_decode((string) $deviceCodeResponse->getBody());

        $this::assertObjectHasProperty('interval', $deviceCode);
        $this::assertEquals(self::INTERVAL_RATE, $deviceCode->interval);
    }

    public function testSettingInternalVisibility(): void
    {
        $client = new ClientEntity();
        $client->setIdentifier('foo');

        $clientRepositoryMock = $this->getMockBuilder(ClientRepositoryInterface::class)->getMock();
        $clientRepositoryMock->method('getClientEntity')->willReturn($client);

        $deviceCode = new DeviceCodeEntity();

        $deviceCodeRepository = $this->getMockBuilder(DeviceCodeRepositoryInterface::class)->getMock();
        $deviceCodeRepository->method('getNewDeviceCode')->willReturn($deviceCode);

        $scope = new ScopeEntity();
        $scope->setIdentifier('basic');
        $scopeRepositoryMock = $this->getMockBuilder(ScopeRepositoryInterface::class)->getMock();
        $scopeRepositoryMock->method('getScopeEntityByIdentifier')->willReturn($scope);

        $grant = new DeviceCodeGrant(
            $deviceCodeRepository,
            $this->getMockBuilder(RefreshTokenRepositoryInterface::class)->getMock(),
            new DateInterval('PT10M'),
            'http://foo/bar',
        );

        $grant->setClientRepository($clientRepositoryMock);
        $grant->setDefaultScope(self::DEFAULT_SCOPE);
        $grant->setScopeRepository($scopeRepositoryMock);
        $grant->setIntervalVisibility(true);

        $request = (new ServerRequest())->withParsedBody([
            'client_id' => 'foo',
            'scope' => 'basic',
        ]);

        $deviceCodeResponse = $grant
            ->respondToDeviceAuthorizationRequest($request)
            ->generateHttpResponse(new Response());

        $deviceCode = json_decode((string) $deviceCodeResponse->getBody());

        $this::assertObjectHasProperty('interval', $deviceCode);
        $this::assertEquals(5, $deviceCode->interval);
    }

    public function testIssueAccessDeniedError(): void
    {
        $client = new ClientEntity();
        $client->setIdentifier('foo');
        $clientRepositoryMock = $this->getMockBuilder(ClientRepositoryInterface::class)->getMock();
        $clientRepositoryMock->method('getClientEntity')->willReturn($client);
        $clientRepositoryMock->method('validateClient')->willReturn(true);

        $refreshTokenRepositoryMock = $this->getMockBuilder(RefreshTokenRepositoryInterface::class)->getMock();
        $refreshTokenRepositoryMock->method('persistNewRefreshToken')->willReturnSelf();
        $refreshTokenRepositoryMock->method('getNewRefreshToken')->willReturn(new RefreshTokenEntity());

        $deviceCodeRepositoryMock = $this->getMockBuilder(DeviceCodeRepositoryInterface::class)->getMock();

        $deviceCode = new DeviceCodeEntity();

        $deviceCode->setIdentifier('deviceCodeEntityIdentifier');
        $deviceCode->setExpiryDateTime(new DateTimeImmutable('+1 hour'));
        $deviceCode->setClient($client);
        $deviceCode->setUserCode('12345678');
        $deviceCodeRepositoryMock->method('getDeviceCodeEntityByDeviceCode')->willReturn($deviceCode);

        $scopeRepositoryMock = $this->getMockBuilder(ScopeRepositoryInterface::class)->getMock();
        $scopeRepositoryMock->expects(self::never())->method('getScopeEntityByIdentifier');
        $scopeRepositoryMock->method('finalizeScopes')->willReturnArgument(0);

        $grant = new DeviceCodeGrant(
            $deviceCodeRepositoryMock,
            $refreshTokenRepositoryMock,
            new DateInterval('PT10M'),
            'http://foo/bar'
        );

        $grant->setClientRepository($clientRepositoryMock);
        $grant->setScopeRepository($scopeRepositoryMock);
        $grant->setDefaultScope(self::DEFAULT_SCOPE);
        $grant->setPrivateKey(new CryptKey('file://' . __DIR__ . '/../Stubs/private.key'));

        $grant->completeDeviceAuthorizationRequest($deviceCode->getIdentifier(), '1', false);

        $serverRequest = (new ServerRequest())->withParsedBody([
                'client_id'     => 'foo',
                'device_code'   => $deviceCode->getIdentifier(),
        ]);

        $responseType = new StubResponseType();

        $this->expectException(OAuthServerException::class);
        $this->expectExceptionCode(9);

        $grant->respondToAccessTokenRequest($serverRequest, $responseType, new DateInterval('PT5M'));
    }
}
