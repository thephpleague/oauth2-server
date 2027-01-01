<?php

declare(strict_types=1);

namespace LeagueTests\Handlers;

use Laminas\Diactoros\Response;
use Laminas\Diactoros\ServerRequest;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\Handlers\TokenIntrospectionHandler;
use League\OAuth2\Server\Repositories\ClientRepositoryInterface;
use League\OAuth2\Server\Repositories\RefreshTokenRepositoryInterface;
use League\OAuth2\Server\ResponseTypes\IntrospectionResponseTypeInterface;
use LeagueTests\Stubs\ClientEntity;
use PHPUnit\Framework\TestCase;

use function json_decode;
use function time;

class TokenIntrospectionHandlerTest extends TestCase
{
    public function testRespondToRequestForAccessToken(): void
    {
        $client = new ClientEntity();
        $client->setConfidential();
        $client->setIdentifier('client1');

        $clientRepository = $this->createMock(ClientRepositoryInterface::class);
        $clientRepository->expects(self::once())
            ->method('getClientEntity')
            ->with('client1')
            ->willReturn($client);
        $clientRepository
            ->expects(self::once())
            ->method('validateClient')
            ->with('client1', 'secret1', null)
            ->willReturn(true);

        $request = (new ServerRequest())->withParsedBody([
            'client_id' => 'client1',
            'client_secret' => 'secret1',
            'token' => 'token1',
        ]);

        $handler = $this->getMockBuilder(TokenIntrospectionHandler::class)->onlyMethods(['resolveToken'])->getMock();
        $handler->setClientRepository($clientRepository);
        $handler->expects(self::once())
            ->method('resolveToken')
            ->with($request)
            ->willReturn(['type' => 'access_token', 'data' => ['jti' => 'access1', 'client_id' => 'client1']]);

        $response = $handler->respondToRequest($request, new Response());
        $response->getBody()->rewind();

        self::assertSame(200, $response->getStatusCode());
        self::assertSame('application/json; charset=UTF-8', $response->getHeaderLine('Content-Type'));
        self::assertSame([
            'active' => true,
            'client_id' => 'client1',
            'token_type' => 'Bearer',
            'jti' => 'access1',
        ], json_decode($response->getBody()->getContents(), true));
    }

    public function testRespondToRequestForRefreshToken(): void
    {
        $client = new ClientEntity();
        $client->setConfidential();
        $client->setIdentifier('client1');

        $clientRepository = $this->createMock(ClientRepositoryInterface::class);
        $clientRepository->expects(self::once())
            ->method('getClientEntity')
            ->with('client1')
            ->willReturn($client);
        $clientRepository
            ->expects(self::once())
            ->method('validateClient')
            ->with('client1', 'secret1', null)
            ->willReturn(true);

        $request = (new ServerRequest())->withParsedBody([
            'client_id' => 'client1',
            'client_secret' => 'secret1',
            'token' => 'token1',
        ]);

        $refreshTokenRepository = $this->createMock(RefreshTokenRepositoryInterface::class);
        $refreshTokenRepository->expects(self::once())
            ->method('isRefreshTokenRevoked')
            ->with('refresh1')
            ->willReturn(false);

        $handler = $this->getMockBuilder(TokenIntrospectionHandler::class)->onlyMethods(['resolveToken'])->getMock();
        $handler->setClientRepository($clientRepository);
        $handler->setRefreshTokenRepository($refreshTokenRepository);
        $handler->expects(self::once())
            ->method('resolveToken')
            ->with($request)
            ->willReturn(['type' => 'refresh_token', 'data' => [
                'client_id' => 'client1',
                'refresh_token_id' => 'refresh1',
                'expire_time' => $expireTime = time() + 1000,
            ]]);

        $response = $handler->respondToRequest($request, new Response());
        $response->getBody()->rewind();

        self::assertSame(200, $response->getStatusCode());
        self::assertSame('application/json; charset=UTF-8', $response->getHeaderLine('Content-Type'));
        self::assertSame([
            'active' => true,
            'client_id' => 'client1',
            'exp' => $expireTime,
            'jti' => 'refresh1',
        ], json_decode($response->getBody()->getContents(), true));
    }

    public function testRespondToRequestForInvalidToken(): void
    {
        $client = new ClientEntity();
        $client->setConfidential();
        $client->setIdentifier('client1');

        $clientRepository = $this->createMock(ClientRepositoryInterface::class);
        $clientRepository->expects(self::once())
            ->method('getClientEntity')
            ->with('client1')
            ->willReturn($client);
        $clientRepository
            ->expects(self::once())
            ->method('validateClient')
            ->with('client1', 'secret1', null)
            ->willReturn(true);

        $request = (new ServerRequest())->withParsedBody([
            'client_id' => 'client1',
            'client_secret' => 'secret1',
            'token' => 'token1',
        ]);

        $handler = $this->getMockBuilder(TokenIntrospectionHandler::class)
            ->onlyMethods(['resolveToken'])->getMock();
        $handler->setClientRepository($clientRepository);
        $handler->expects(self::once())
            ->method('resolveToken')
            ->with($request)
            ->willReturn(null);

        $response = $handler->respondToRequest($request, new Response());
        $response->getBody()->rewind();

        self::assertSame(200, $response->getStatusCode());
        self::assertSame('application/json; charset=UTF-8', $response->getHeaderLine('Content-Type'));
        self::assertSame(['active' => false], json_decode($response->getBody()->getContents(), true));
    }

    public function testSetResponseType(): void
    {
        $client = new ClientEntity();
        $client->setConfidential();
        $client->setIdentifier('client1');

        $clientRepository = $this->createMock(ClientRepositoryInterface::class);
        $clientRepository->expects(self::once())
            ->method('getClientEntity')
            ->with('client1')
            ->willReturn($client);
        $clientRepository
            ->expects(self::once())
            ->method('validateClient')
            ->with('client1', 'secret1', null)
            ->willReturn(true);

        $request = (new ServerRequest())->withParsedBody([
            'client_id' => 'client1',
            'client_secret' => 'secret1',
            'token' => 'token1',
        ]);

        $response = new Response();

        $responseType = $this->createMock(IntrospectionResponseTypeInterface::class);
        $responseType->expects(self::once())->method('setActive')->with(true);
        $responseType->expects(self::once())->method('setTokenType')->with('foo');
        $responseType->expects(self::once())->method('setTokenData')->with(['client_id' => 'client1', 'bar' => 'baz']);
        $responseType->expects(self::once())->method('generateHttpResponse')->with($response)->willReturnArgument(0);

        $handler = $this->getMockBuilder(TokenIntrospectionHandler::class)->onlyMethods(['resolveToken'])->getMock();
        $handler->setClientRepository($clientRepository);
        $handler->setResponseType($responseType);
        $handler->expects(self::once())
            ->method('resolveToken')
            ->with($request)
            ->willReturn(['type' => 'foo', 'data' => ['client_id' => 'client1', 'bar' => 'baz']]);

        $result = $handler->respondToRequest($request, $response);

        self::assertSame($response, $result);
    }

    public function testAudienceOnlyOpensAccessTokens(): void
    {
        $client = new ClientEntity();
        $client->setIdentifier('api1');

        $tokenData = ['client_id' => 'client1', 'aud' => ['api1']];
        $handler = new TokenIntrospectionHandler();

        self::assertTrue((fn () => $this->mayIntrospect($client, 'access_token', $tokenData))->call($handler));
        self::assertFalse((fn () => $this->mayIntrospect($client, 'refresh_token', $tokenData))->call($handler));
    }

    public function testRespondToRequestInvalidClientCredentials(): void
    {
        $client = new ClientEntity();
        $client->setConfidential();
        $client->setIdentifier('client1');

        $clientRepository = $this->createMock(ClientRepositoryInterface::class);
        $clientRepository->expects(self::once())
            ->method('getClientEntity')
            ->with('client1')
            ->willReturn($client);
        $clientRepository
            ->expects(self::once())
            ->method('validateClient')
            ->with('client1', 'secret1', null)
            ->willReturn(false);

        $request = (new ServerRequest())->withParsedBody([
            'client_id' => 'client1',
            'client_secret' => 'secret1',
            'token' => 'token1',
        ]);

        $handler = new TokenIntrospectionHandler();
        $handler->setClientRepository($clientRepository);

        try {
            $handler->respondToRequest($request, new Response());
        } catch (OAuthServerException $e) {
            self::assertSame(4, $e->getCode());
            self::assertSame('invalid_client', $e->getErrorType());

            return;
        }

        self::fail('The expected exception was not thrown');
    }

    public function testRespondToRequestMissingToken(): void
    {
        $client = new ClientEntity();
        $client->setConfidential();
        $client->setIdentifier('client1');

        $clientRepository = $this->createMock(ClientRepositoryInterface::class);
        $clientRepository->expects(self::once())
            ->method('getClientEntity')
            ->with('client1')
            ->willReturn($client);
        $clientRepository
            ->expects(self::once())
            ->method('validateClient')
            ->with('client1', 'secret1', null)
            ->willReturn(true);

        $request = (new ServerRequest())->withParsedBody([
            'client_id' => 'client1',
            'client_secret' => 'secret1',
        ]);

        $handler = new TokenIntrospectionHandler();
        $handler->setClientRepository($clientRepository);

        try {
            $handler->respondToRequest($request, new Response());
        } catch (OAuthServerException $e) {
            self::assertSame(3, $e->getCode());
            self::assertSame('invalid_request', $e->getErrorType());

            return;
        }

        self::fail('The expected exception was not thrown');
    }
}
