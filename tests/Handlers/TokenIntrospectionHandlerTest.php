<?php

declare(strict_types=1);

namespace LeagueTests\Handlers;

use Closure;
use DateTime;
use DateTimeImmutable;
use Laminas\Diactoros\Response;
use Laminas\Diactoros\ServerRequest;
use League\OAuth2\Server\AuthorizationValidators\BearerTokenValidatorInterface;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\Handlers\TokenIntrospectionHandler;
use League\OAuth2\Server\Repositories\ClientRepositoryInterface;
use League\OAuth2\Server\Repositories\RefreshTokenRepositoryInterface;
use League\OAuth2\Server\ResponseTypes\IntrospectionResponseTypeInterface;
use LeagueTests\Stubs\ClientEntity;
use LogicException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ResponseInterface;

use function json_decode;
use function json_encode;
use function time;

use const JSON_THROW_ON_ERROR;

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

    /**
     * @param Closure(int): array<non-empty-string, mixed> $createClaims Called with the current time, because PHPUnit calls
     *                                                                   data providers long before it runs the test
     */
    #[DataProvider('validityPeriodProvider')]
    public function testValidityPeriodOfAccessToken(Closure $createClaims, bool $expected): void
    {
        self::assertSame($expected, $this->introspectClaims($createClaims(time()))['active']);
    }

    /**
     * A token must not be accepted on or after "exp", and may be used from "nbf" on (RFC 7519, section 4.1).
     */
    public function testLimitsOfTheValidityPeriod(): void
    {
        self::assertFalse($this->introspectClaims(['exp' => time()])['active']);
        self::assertTrue($this->introspectClaims(['nbf' => time()])['active']);
    }

    /**
     * @return array<string, array{Closure(int): array<non-empty-string, mixed>, bool}>
     */
    public static function validityPeriodProvider(): array
    {
        $date = static fn (int $timestamp): DateTimeImmutable => new DateTimeImmutable('@' . $timestamp);

        return [
            'no limits' => [static fn (): array => [], true],
            'null' => [static fn (): array => ['exp' => null, 'nbf' => null], true],
            'valid timestamps' => [static fn (int $now): array => ['exp' => $now + 60, 'nbf' => $now - 60], true],
            'valid numeric strings' => [
                static fn (int $now): array => ['exp' => (string) ($now + 60), 'nbf' => (string) ($now - 60)],
                true,
            ],
            'valid dates' => [
                static fn (int $now): array => ['exp' => $date($now + 60), 'nbf' => new DateTime('@' . ($now - 60))],
                true,
            ],
            'expired timestamp' => [static fn (int $now): array => ['exp' => $now - 60], false],
            'expired float' => [static fn (int $now): array => ['exp' => $now - 59.5], false],
            'expired numeric string' => [static fn (int $now): array => ['exp' => (string) ($now - 60)], false],
            'expired date' => [static fn (int $now): array => ['exp' => $date($now - 60)], false],
            'expired at 0' => [static fn (): array => ['exp' => 0], false],
            'future timestamp' => [static fn (int $now): array => ['exp' => $now + 120, 'nbf' => $now + 60], false],
            'future date' => [static fn (int $now): array => ['nbf' => $date($now + 60)], false],
        ];
    }

    /**
     * @param non-empty-string $claim
     */
    #[DataProvider('malformedDateProvider')]
    public function testMalformedDateIsNotIgnored(string $claim, mixed $value): void
    {
        $this->expectException(LogicException::class);
        $this->expectExceptionMessage('did not return the "' . $claim . '"');

        $this->introspectClaims([$claim => $value]);
    }

    /**
     * @return array<string, array{non-empty-string, mixed}>
     */
    public static function malformedDateProvider(): array
    {
        return [
            'exp as a date string' => ['exp', '2020-01-01 00:00:00'],
            'nbf as a date string' => ['nbf', '9999-01-01 00:00:00'],
            'exp as a boolean' => ['exp', false],
            'nbf as an array' => ['nbf', [1]],
        ];
    }

    public function testResponseTypeIsNotSharedBetweenRequests(): void
    {
        $handler = new TokenIntrospectionHandler();
        $handler->setResponseType(new class () implements IntrospectionResponseTypeInterface {
            /** @var array<string, mixed> */
            private array $data = [];

            public function setActive(bool $active): void
            {
                $this->data['active'] = $active;
            }

            public function setTokenType(string $tokenType): void
            {
                $this->data['type'] = $tokenType;
            }

            /**
             * {@inheritdoc}
             */
            public function setTokenData(array $tokenData): void
            {
                $this->data += $tokenData;
            }

            public function generateHttpResponse(ResponseInterface $response): ResponseInterface
            {
                $response->getBody()->write(json_encode($this->data, flags: JSON_THROW_ON_ERROR));

                return $response;
            }
        });

        self::assertSame('access1', $this->introspectClaims([], $handler)['jti']);
        self::assertSame(['active' => false], $this->introspectClaims(['client_id' => 'client2'], $handler));
    }

    /**
     * Introspect a token for which the validator returns the given claims.
     *
     * @param array<non-empty-string, mixed> $claims
     *
     * @return array<string, mixed>
     */
    private function introspectClaims(
        array $claims,
        TokenIntrospectionHandler $handler = new TokenIntrospectionHandler()
    ): array {
        $client = new ClientEntity();
        $client->setConfidential();
        $client->setIdentifier('client1');

        $clientRepository = $this->createMock(ClientRepositoryInterface::class);
        $clientRepository->method('getClientEntity')->willReturn($client);
        $clientRepository->method('validateClient')->willReturn(true);

        $validator = $this->createMock(BearerTokenValidatorInterface::class);
        $validator->method('validateBearerToken')->willReturn($claims + ['jti' => 'access1', 'client_id' => 'client1']);

        $handler->setClientRepository($clientRepository);
        $handler->setBearerTokenValidator($validator);

        $response = $handler->respondToRequest(
            (new ServerRequest())->withParsedBody([
                'client_id' => 'client1',
                'client_secret' => 'secret1',
                'token' => 'token1',
            ]),
            new Response()
        );

        $body = json_decode((string) $response->getBody(), true);
        self::assertIsArray($body);

        return $body;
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
