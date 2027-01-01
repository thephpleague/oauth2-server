<?php

declare(strict_types=1);

namespace LeagueTests;

use DateInterval;
use DateTimeImmutable;
use InvalidArgumentException;
use Laminas\Diactoros\Response;
use Laminas\Diactoros\ServerRequest;
use Laminas\Diactoros\ServerRequestFactory;
use League\OAuth2\Server\AuthorizationValidators\AuthorizationValidatorInterface;
use League\OAuth2\Server\BearerChallenge;
use League\OAuth2\Server\CryptKey;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\Repositories\AccessTokenRepositoryInterface;
use League\OAuth2\Server\ResourceServer;
use LeagueTests\Stubs\AccessTokenEntity;
use LeagueTests\Stubs\ClientEntity;
use LogicException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;

use function json_decode;

class ResourceServerTest extends TestCase
{
    public function testValidateAuthenticatedRequest(): void
    {
        $server = new ResourceServer(
            $this->getMockBuilder(AccessTokenRepositoryInterface::class)->getMock(),
            'file://' . __DIR__ . '/Stubs/public.key'
        );

        try {
            $server->validateAuthenticatedRequest(ServerRequestFactory::fromGlobals());
        } catch (OAuthServerException $e) {
            self::assertEquals('Missing "Authorization" header', $e->getHint());
        }
    }

    public function testWithoutChallengeNothingChanges(): void
    {
        foreach ([new ServerRequest(), $this->requestWithExpiredToken()] as $request) {
            $exception = $this->reject($this->createServer(), $request);
            $response = $exception->generateHttpResponse(new Response());

            self::assertSame(9, $exception->getCode());
            self::assertNull($exception->getBearerChallenge());
            self::assertSame(401, $response->getStatusCode());
            self::assertSame('access_denied', $this->decode($response)['error']);
            self::assertFalse($response->hasHeader('WWW-Authenticate'));
        }
    }

    public function testWithoutChallengeTheExceptionOfTheValidatorIsRethrown(): void
    {
        $original = OAuthServerException::accessDenied('hint');

        self::assertSame($original, $this->reject($this->createServer($original), $this->bearerRequest()));
    }

    #[DataProvider('requestsWithoutBearerToken')]
    public function testChallengeWithoutToken(ServerRequestInterface $request): void
    {
        $server = $this->createServer();
        $server->setBearerChallenge($this->challenge());

        $exception = $this->reject($server, $request);
        $response = $exception->generateHttpResponse(new Response());

        self::assertSame(9, $exception->getCode());
        self::assertSame(401, $response->getStatusCode());
        self::assertSame('access_denied', $this->decode($response)['error']);
        self::assertSame(
            ['Bearer realm="api", scope="basic", resource_metadata="https://api.example.com/metadata"'],
            $response->getHeader('WWW-Authenticate')
        );
    }

    /**
     * @return array<string, array{ServerRequestInterface}>
     */
    public static function requestsWithoutBearerToken(): array
    {
        return [
            'no header' => [new ServerRequest()],
            'empty header' => [(new ServerRequest())->withHeader('Authorization', '')],
            'scheme only' => [(new ServerRequest())->withHeader('Authorization', 'Bearer')],
            'scheme and space' => [(new ServerRequest())->withHeader('Authorization', 'Bearer ')],
            'other scheme' => [(new ServerRequest())->withHeader('Authorization', 'Basic Zm9vOmJhcg==')],
            'similar scheme' => [(new ServerRequest())->withHeader('Authorization', 'BearerX abc')],
        ];
    }

    public function testChallengeWithToken(): void
    {
        $server = $this->createServer();
        $server->setBearerChallenge($this->challenge());

        // PSR-7 implementations do not have to trim header values
        $untrimmedRequest = $this->createMock(ServerRequestInterface::class);
        $untrimmedRequest->method('hasHeader')->willReturn(true);
        $untrimmedRequest->method('getHeader')->willReturn([' Bearer abc']);

        foreach (
            [
                [$this->requestWithExpiredToken(), 'Access token could not be verified'],
                [$this->bearerRequest(), 'The JWT string must have two dots'],
                [$this->bearerRequest('bearer'), 'The JWT string must have two dots'],
                [$untrimmedRequest, 'The JWT string must have two dots'],
            ] as [$request, $hint]
        ) {
            $exception = $this->reject($server, $request);
            $response = $exception->generateHttpResponse(new Response());

            self::assertSame(19, $exception->getCode());
            self::assertSame('invalid_token', $exception->getErrorType());
            self::assertSame(401, $response->getStatusCode());
            self::assertSame(
                [
                    'error' => 'invalid_token',
                    'error_description' => 'The access token provided is expired, revoked, malformed, or invalid for other reasons.',
                    'hint' => $hint,
                ],
                $this->decode($response)
            );
            self::assertSame(
                [
                    'Bearer realm="api", error="invalid_token", '
                    . 'error_description="The access token provided is expired, revoked, malformed, or invalid for other reasons.", '
                    . 'scope="basic", resource_metadata="https://api.example.com/metadata"',
                ],
                $response->getHeader('WWW-Authenticate')
            );

            $previous = $exception->getPrevious();
            self::assertInstanceOf(OAuthServerException::class, $previous);
            self::assertSame('access_denied', $previous->getErrorType());
        }
    }

    public function testChallengeWithCustomValidator(): void
    {
        $server = $this->createServer(OAuthServerException::accessDenied('custom'));
        $server->setBearerChallenge($this->challenge());

        $exception = $this->reject($server, $this->bearerRequest());

        self::assertSame('invalid_token', $exception->getErrorType());
        self::assertSame('custom', $exception->getHint());
    }

    /**
     * A custom validator may read the token from elsewhere, and then knows
     * better than the resource server whether there was one.
     */
    public function testErrorsOfCustomValidatorAreCompleted(): void
    {
        $server = $this->createServer(OAuthServerException::invalidToken('custom'));
        $server->setBearerChallenge(new BearerChallenge('api'));
        $header = $this->reject($server, new ServerRequest())->getHttpHeaders()['WWW-Authenticate'];

        self::assertStringStartsWith('Bearer realm="api", error="invalid_token", ', $header);

        $server = $this->createServer(OAuthServerException::insufficientScope(['write']));
        $server->setBearerChallenge($this->challenge());
        $exception = $this->reject($server, $this->bearerRequest());

        self::assertSame(403, $exception->getHttpStatusCode());
        self::assertSame(
            'Bearer realm="api", error="insufficient_scope", '
            . 'error_description="The request requires higher privileges than provided by the access token.", '
            . 'scope="write", resource_metadata="https://api.example.com/metadata"',
            $exception->getHttpHeaders()['WWW-Authenticate']
        );
    }

    public function testInvalidRequestIsChallenged(): void
    {
        $server = $this->createServer(OAuthServerException::invalidRequest('access_token'));
        $server->setBearerChallenge(new BearerChallenge('api'));
        $exception = $this->reject($server, $this->bearerRequest());

        self::assertSame(400, $exception->getHttpStatusCode());
        self::assertStringStartsWith(
            'Bearer realm="api", error="invalid_request", ',
            $exception->getHttpHeaders()['WWW-Authenticate']
        );

        $original = new OAuthServerException('message', 100, 'access_denied', 400);
        $server = $this->createServer($original);
        $server->setBearerChallenge(new BearerChallenge('api'));

        self::assertSame($original, $this->reject($server, $this->bearerRequest()));
        self::assertSame('Bearer realm="api"', $original->getHttpHeaders()['WWW-Authenticate']);
    }

    public function testCustomErrorIsKept(): void
    {
        $server = $this->createServer(
            new OAuthServerException("Say \"please\"\r\nX-Injected: 1", 100, 'insufficient_user_authentication', 401)
        );
        $server->setBearerChallenge(new BearerChallenge('api'));

        self::assertSame(
            'Bearer realm="api", error="insufficient_user_authentication"',
            $this->reject($server, $this->bearerRequest())->getHttpHeaders()['WWW-Authenticate']
        );
    }

    /**
     * The same exception results in a normal response without a challenge.
     */
    public function testErrorTypeThatIsNotAllowedInTheHeaderIsLeftOut(): void
    {
        foreach (['', 'a "b"', 'a\\b', "a\r\nX-Injected: 1", 'é'] as $errorType) {
            $server = $this->createServer(new OAuthServerException('message', 100, $errorType, 401));
            $server->setBearerChallenge(new BearerChallenge('api'));
            $response = $this->reject($server, $this->bearerRequest())->generateHttpResponse(new Response());

            self::assertSame(401, $response->getStatusCode());
            self::assertSame(['Bearer realm="api"'], $response->getHeader('WWW-Authenticate'));
            self::assertSame($errorType, $this->decode($response)['error']);
        }
    }

    public function testChangedPayloadIsKept(): void
    {
        $original = OAuthServerException::accessDenied('internal hint');
        $original->setPayload(['error' => 'access_denied', 'trace_id' => '42']);
        $server = $this->createServer($original);
        $server->setBearerChallenge(new BearerChallenge('api'));

        $exception = $this->reject($server, $this->bearerRequest());

        self::assertSame(['error' => 'invalid_token', 'trace_id' => '42'], $exception->getPayload());
        self::assertSame('internal hint', $exception->getHint());
        self::assertSame($original, $exception->getPrevious());
        self::assertSame(
            'Bearer realm="api", error="invalid_token"',
            $exception->getHttpHeaders()['WWW-Authenticate']
        );

        $original->setPayload(['error' => 'custom', 'error_description' => 'Custom']);

        self::assertSame(
            ['error' => 'custom', 'error_description' => 'Custom'],
            $this->reject($server, $this->bearerRequest())->getPayload()
        );
    }

    public function testMessageThatIsNotInThePayloadIsNotSent(): void
    {
        $exception = new OAuthServerException('User 42 is banned', 100, 'invalid_token', 401);
        $exception->setPayload(['error' => 'invalid_token']);
        $server = $this->createServer($exception);
        $server->setBearerChallenge(new BearerChallenge('api'));

        self::assertSame(
            'Bearer realm="api", error="invalid_token"',
            $this->reject($server, $this->bearerRequest())->getHttpHeaders()['WWW-Authenticate']
        );
    }

    public function testSubclassOfTheExceptionIsKept(): void
    {
        $original = new class ('Locked', 50, 'access_denied', 401) extends OAuthServerException {
        };
        $server = $this->createServer($original);
        $server->setBearerChallenge(new BearerChallenge('api'));

        self::assertSame($original, $this->reject($server, $this->bearerRequest()));
        self::assertSame('access_denied', $original->getPayload()['error']);
        self::assertSame('Bearer realm="api"', $original->getHttpHeaders()['WWW-Authenticate']);
    }

    public function testForbiddenRequestWithTokenGetsNoChallenge(): void
    {
        $original = new OAuthServerException('No access to this tenant', 9, 'access_denied', 403);
        $server = $this->createServer($original);
        $server->setBearerChallenge($this->challenge());

        self::assertSame($original, $this->reject($server, $this->bearerRequest()));

        $response = $original->generateHttpResponse(new Response());

        self::assertSame(403, $response->getStatusCode());
        self::assertSame('access_denied', $this->decode($response)['error']);
        self::assertFalse($response->hasHeader('WWW-Authenticate'));

        // The client needs the challenge to find out how to get a token
        self::assertStringStartsWith(
            'Bearer realm="api", scope=',
            $this->reject($server, new ServerRequest())->getHttpHeaders()['WWW-Authenticate']
        );
    }

    public function testServerErrorsAndRedirectsAreNotChallenged(): void
    {
        foreach (
            [
                OAuthServerException::serverError('hint'),
                OAuthServerException::accessDenied('hint', 'https://example.com'),
            ] as $original
        ) {
            $server = $this->createServer($original);
            $server->setBearerChallenge($this->challenge());

            self::assertSame($original, $this->reject($server, $this->bearerRequest()));
            self::assertArrayNotHasKey('WWW-Authenticate', $original->getHttpHeaders());
        }
    }

    public function testInvalidClientKeepsItsScheme(): void
    {
        $request = (new ServerRequest())->withHeader('Authorization', 'Basic Zm9vOmJhcg==');
        $server = $this->createServer(OAuthServerException::invalidClient($request));
        $server->setBearerChallenge($this->challenge());

        self::assertSame(
            'Basic realm="OAuth"',
            $this->reject($server, $request)->getHttpHeaders()['WWW-Authenticate']
        );
    }

    public function testChallengeWithoutParametersIsRejected(): void
    {
        $this->expectException(LogicException::class);

        $this->createServer()->setBearerChallenge(new BearerChallenge());
    }

    public function testInsufficientScope(): void
    {
        $server = $this->createServer();
        $server->setBearerChallenge($this->challenge());

        $previous = new LogicException();
        $exception = $server->insufficientScope(
            ['files:read', 'files:write'],
            'File write permission required',
            $previous
        );
        $response = $exception->generateHttpResponse(new Response());

        self::assertSame(18, $exception->getCode());
        self::assertSame($previous, $exception->getPrevious());
        self::assertSame(403, $response->getStatusCode());
        self::assertSame(
            ['error' => 'insufficient_scope', 'error_description' => 'File write permission required'],
            $this->decode($response)
        );
        self::assertSame(
            [
                'Bearer realm="api", error="insufficient_scope", error_description="File write permission required", '
                . 'scope="files:read files:write", resource_metadata="https://api.example.com/metadata"',
            ],
            $response->getHeader('WWW-Authenticate')
        );
    }

    public function testInsufficientScopeWithoutChallenge(): void
    {
        self::assertSame(
            'Bearer error="insufficient_scope", error_description="Denied", scope="write"',
            $this->createServer()->insufficientScope(['write'], 'Denied')->getHttpHeaders()['WWW-Authenticate']
        );
    }

    /**
     * @param list<string> $scopes
     */
    #[DataProvider('invalidInsufficientScopeArguments')]
    public function testInsufficientScopeRejectsInvalidArguments(array $scopes, ?string $description): void
    {
        $this->expectException(InvalidArgumentException::class);

        $this->createServer()->insufficientScope($scopes, $description);
    }

    /**
     * @return array<string, array{list<string>, string|null}>
     */
    public static function invalidInsufficientScopeArguments(): array
    {
        return [
            'no scopes' => [[], null],
            'malformed scope' => [['a b'], null],
            'quote in description' => [['a'], 'The "a" scope'],
            'line break in description' => [['a'], "a\r\nX-Injected: 1"],
        ];
    }

    private function createServer(?OAuthServerException $exception = null): ResourceServer
    {
        $validator = null;

        if ($exception !== null) {
            $validator = $this->createMock(AuthorizationValidatorInterface::class);
            $validator->method('validateAuthorization')->willThrowException($exception);
        }

        return new ResourceServer(
            $this->createMock(AccessTokenRepositoryInterface::class),
            'file://' . __DIR__ . '/Stubs/public.key',
            $validator
        );
    }

    private function challenge(): BearerChallenge
    {
        return new BearerChallenge('api', 'https://api.example.com/metadata', ['basic']);
    }

    private function bearerRequest(string $scheme = 'Bearer'): ServerRequestInterface
    {
        return (new ServerRequest())->withHeader('Authorization', $scheme . ' abc');
    }

    private function requestWithExpiredToken(): ServerRequestInterface
    {
        $client = new ClientEntity();
        $client->setIdentifier('clientName');

        $accessToken = new AccessTokenEntity();
        $accessToken->setIdentifier('test');
        $accessToken->setUserIdentifier('123');
        $accessToken->setExpiryDateTime((new DateTimeImmutable())->sub(new DateInterval('PT1H')));
        $accessToken->setClient($client);
        $accessToken->setPrivateKey(new CryptKey('file://' . __DIR__ . '/Stubs/private.key'));

        return (new ServerRequest())->withHeader('Authorization', 'Bearer ' . $accessToken->toString());
    }

    private function reject(ResourceServer $server, ServerRequestInterface $request): OAuthServerException
    {
        try {
            $server->validateAuthenticatedRequest($request);
        } catch (OAuthServerException $exception) {
            return $exception;
        }

        self::fail('The request should have been rejected');
    }

    /**
     * @return array<string, string>
     */
    private function decode(ResponseInterface $response): array
    {
        return json_decode((string) $response->getBody(), true);
    }
}
