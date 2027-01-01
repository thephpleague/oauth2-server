<?php

declare(strict_types=1);

namespace LeagueTests\DPoP;

use DateInterval;
use DateTimeImmutable;
use Laminas\Diactoros\Response;
use Laminas\Diactoros\ServerRequest;
use Lcobucci\JWT\Configuration;
use Lcobucci\JWT\Signer\Key\InMemory;
use Lcobucci\JWT\Signer\Rsa\Sha256;
use League\OAuth2\Server\AuthorizationValidators\AuthorizationValidatorInterface;
use League\OAuth2\Server\AuthorizationValidators\BearerTokenValidator;
use League\OAuth2\Server\CryptKey;
use League\OAuth2\Server\DPoP\DPoPChallenge;
use League\OAuth2\Server\DPoP\DPoPProofValidator;
use League\OAuth2\Server\DPoP\DPoPTokenBinding;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\Middleware\ResourceServerMiddleware;
use League\OAuth2\Server\Repositories\AccessTokenRepositoryInterface;
use League\OAuth2\Server\ResourceServer;
use LeagueTests\Stubs\ClientEntity;
use LeagueTests\Stubs\DPoPAccessTokenEntity;
use LeagueTests\Stubs\DPoPKey;
use LeagueTests\Stubs\FixedDPoPNonceRepository;
use LeagueTests\Stubs\InMemoryDPoPProofRepository;
use LogicException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use stdClass;

use function json_decode;

class DPoPResourceServerTest extends TestCase
{
    private const URI = 'https://api.example.com/files';
    private const CHALLENGE = 'DPoP algs="ES256"';
    private const INVALID_TOKEN_CHALLENGE = 'DPoP error="invalid_token", error_description="The access token provided '
        . 'is expired, revoked, malformed, or invalid for other reasons.", algs="ES256"';
    private const INVALID_PROOF_CHALLENGE = 'DPoP error="invalid_dpop_proof", '
        . 'error_description="The DPoP proof is missing or invalid.", algs="ES256"';

    private DPoPKey $key;

    private InMemoryDPoPProofRepository $proofRepository;

    private bool $tokenRevoked = false;

    protected function setUp(): void
    {
        $this->key = new DPoPKey();
        $this->proofRepository = new InMemoryDPoPProofRepository();
    }

    private function createServer(
        bool $enabled = true,
        bool $required = false,
        ?AuthorizationValidatorInterface $validator = null,
        ?FixedDPoPNonceRepository $nonceRepository = null,
        DPoPChallenge $challenge = new DPoPChallenge()
    ): ResourceServer {
        $accessTokenRepository = $this->createMock(AccessTokenRepositoryInterface::class);
        $accessTokenRepository->method('isAccessTokenRevoked')->willReturnCallback(fn (): bool => $this->tokenRevoked);

        $server = new ResourceServer($accessTokenRepository, 'file://' . __DIR__ . '/../Stubs/public.key', $validator);

        if ($enabled) {
            $server->enableDPoP(
                new DPoPProofValidator(
                    $this->proofRepository,
                    'https://api.example.com',
                    nonceRepository: $nonceRepository
                ),
                $challenge,
                $required
            );
        }

        return $server;
    }

    private function createToken(?DPoPKey $key, string $lifetime = 'PT1H'): string
    {
        $client = new ClientEntity();
        $client->setIdentifier('client');

        $token = new DPoPAccessTokenEntity();
        $token->setIdentifier('token');
        $token->setClient($client);
        $token->setUserIdentifier('user');
        $token->setPrivateKey(new CryptKey('file://' . __DIR__ . '/../Stubs/private.key'));
        $token->setExpiryDateTime(
            $lifetime === 'expired' ? new DateTimeImmutable('-1 minute') : (new DateTimeImmutable())->add(new DateInterval($lifetime))
        );

        $thumbprint = $key?->getThumbprint() ?? '';

        if ($thumbprint !== '') {
            $token->setDPoPKeyThumbprint($thumbprint);
        }

        return $token->toString();
    }

    /**
     * @param string|string[]|null $authorization
     * @param string|string[]|null $proof
     */
    private static function createRequest(string|array|null $authorization, string|array|null $proof = null): ServerRequest
    {
        $request = new ServerRequest([], [], self::URI . '?a=b', 'GET');

        if ($authorization !== null) {
            $request = $request->withHeader('Authorization', $authorization);
        }

        return $proof === null ? $request : $request->withHeader('DPoP', $proof);
    }

    private function createBoundRequest(string $token, ?DPoPKey $key = null, string $scheme = 'DPoP'): ServerRequest
    {
        return self::createRequest(
            $scheme . ' ' . $token,
            ($key ?? $this->key)->createResourceProof('GET', self::URI, $token)
        );
    }

    private function assertRejected(
        ResourceServer $server,
        ServerRequestInterface $request,
        string $errorType,
        ?string $challenge,
        string $hint = '',
        int $status = 401
    ): void {
        try {
            $server->validateAuthenticatedRequest($request);
            self::fail('The request was accepted');
        } catch (OAuthServerException $exception) {
            self::assertSame($errorType, $exception->getErrorType());
            self::assertSame($status, $exception->getHttpStatusCode());
            self::assertSame($challenge, $exception->getHttpHeaders()['WWW-Authenticate'] ?? null);
            self::assertStringContainsString($hint, (string) $exception->getHint());
        }

        self::assertSame([], $this->proofRepository->proofs, 'A rejected request must not use up storage');
    }

    public function testAcceptsBoundToken(): void
    {
        $token = $this->createToken($this->key);

        foreach (['DPoP', 'dpop', 'DPOP'] as $scheme) {
            $request = $this->createBoundRequest($token, scheme: $scheme);
            $validated = $this->createServer()->validateAuthenticatedRequest($request);

            self::assertSame('token', $validated->getAttribute('oauth_access_token_id'));
            self::assertSame('client', $validated->getAttribute('oauth_client_id'));
            self::assertSame('user', $validated->getAttribute('oauth_user_id'));
            self::assertSame($this->key->getThumbprint(), $validated->getAttribute('oauth_dpop_jkt'));
            self::assertArrayNotHasKey(DPoPTokenBinding::class, $validated->getAttributes());
            self::assertEquals($request->getHeaders(), $validated->getHeaders());
        }
    }

    public function testAcceptsBearerTokenNextToDPoP(): void
    {
        $token = $this->createToken(null);

        foreach ([self::createRequest('Bearer ' . $token), $this->createBoundRequest($token, scheme: 'Bearer')] as $request) {
            $validated = $this->createServer()->validateAuthenticatedRequest($request);

            self::assertSame('token', $validated->getAttribute('oauth_access_token_id'));
            self::assertArrayNotHasKey('oauth_dpop_jkt', $validated->getAttributes());
            self::assertArrayNotHasKey(DPoPTokenBinding::class, $validated->getAttributes());
        }
    }

    public function testAttributesAreTheSameWithoutDPoP(): void
    {
        $request = self::createRequest('Bearer ' . $this->createToken(null));

        self::assertSame(
            ['oauth_access_token_id', 'oauth_client_id', 'oauth_user_id', 'oauth_scopes'],
            array_keys($this->createServer(false)->validateAuthenticatedRequest($request)->getAttributes())
        );
    }

    public function testBoundTokenIsNotABearerToken(): void
    {
        $token = $this->createToken($this->key);

        foreach ([true, false] as $enabled) {
            foreach (
                [
                    self::createRequest('Bearer ' . $token),
                    self::createRequest('bearer ' . $token),
                    // The validator accepts a token without a scheme
                    self::createRequest($token),
                    $this->createBoundRequest($token, scheme: 'Bearer'),
                ] as $request
            ) {
                $this->assertRejected(
                    $this->createServer($enabled),
                    $request,
                    'access_denied',
                    $enabled ? self::CHALLENGE : null,
                    'bound to a DPoP key'
                );
            }
        }
    }

    public function testDPoPSchemeIsRejectedIfNotEnabled(): void
    {
        foreach ([$this->createToken($this->key), $this->createToken(null)] as $token) {
            $this->assertRejected($this->createServer(false), $this->createBoundRequest($token), 'access_denied', null);
        }
    }

    public function testUnboundTokenCannotBeUsedWithTheDPoPScheme(): void
    {
        $this->assertRejected(
            $this->createServer(),
            $this->createBoundRequest($this->createToken(null)),
            'invalid_token',
            self::INVALID_TOKEN_CHALLENGE,
            'not bound'
        );
    }

    public function testStolenTokenCannotBeUsedWithAnotherKey(): void
    {
        $this->assertRejected(
            $this->createServer(),
            $this->createBoundRequest($this->createToken($this->key), new DPoPKey()),
            'invalid_token',
            self::INVALID_TOKEN_CHALLENGE,
            'another DPoP key'
        );
    }

    public function testRequiresValidProof(): void
    {
        $token = $this->createToken($this->key);
        $valid = $this->key->createResourceProof('GET', self::URI, $token);
        $proofs = [
            'missing' => null,
            'empty' => '',
            'two' => [$valid, $this->key->createResourceProof('GET', self::URI, $token)],
            'without ath' => $this->key->createProof('GET', self::URI),
            'for another token' => $this->key->createResourceProof('GET', self::URI, $this->createToken($this->key) . 'a'),
            'for another method' => $this->key->createResourceProof('POST', self::URI, $token),
            'for another URI' => $this->key->createResourceProof('GET', 'https://api.example.com/other', $token),
        ];

        foreach ($proofs as $proof) {
            $this->assertRejected(
                $this->createServer(),
                self::createRequest('DPoP ' . $token, $proof),
                'invalid_dpop_proof',
                self::INVALID_PROOF_CHALLENGE
            );
        }
    }

    public function testProofCannotBeReplayed(): void
    {
        $server = $this->createServer();
        $request = $this->createBoundRequest($this->createToken($this->key));
        $server->validateAuthenticatedRequest($request);

        try {
            $server->validateAuthenticatedRequest($request);
            self::fail('The proof was accepted twice');
        } catch (OAuthServerException $exception) {
            self::assertSame('invalid_dpop_proof', $exception->getErrorType());
            self::assertSame(self::INVALID_PROOF_CHALLENGE, $exception->getHttpHeaders()['WWW-Authenticate']);
        }
    }

    public function testInvalidTokens(): void
    {
        $token = $this->createToken($this->key);

        foreach ([$this->createToken($this->key, 'expired'), substr($token, 0, -4) . 'AAAA', 'a', 'a.b.c', 'a+/~=='] as $invalid) {
            $this->assertRejected(
                $this->createServer(),
                $this->createBoundRequest($invalid),
                'invalid_token',
                self::INVALID_TOKEN_CHALLENGE
            );
        }

        $this->tokenRevoked = true;
        $this->assertRejected(
            $this->createServer(),
            $this->createBoundRequest($token),
            'invalid_token',
            self::INVALID_TOKEN_CHALLENGE,
            'revoked'
        );
    }

    public function testMalformedCredentials(): void
    {
        $token = $this->createToken($this->key);
        $proof = $this->key->createResourceProof('GET', self::URI, $token);

        foreach (['DPoP', 'DPoP ', 'DPoP a b', 'DPoP ' . $token . ', Bearer ' . $token, 'DPoP "' . $token . '"', "DPoP\t" . $token] as $value) {
            $this->assertRejected(
                $this->createServer(),
                self::createRequest($value, $proof),
                'invalid_token',
                self::INVALID_TOKEN_CHALLENGE,
                'Malformed'
            );
        }
    }

    public function testMultipleCredentials(): void
    {
        $token = $this->createToken($this->key);

        $this->assertRejected(
            $this->createServer(),
            self::createRequest(
                ['DPoP ' . $token, 'Bearer ' . $token],
                $this->key->createResourceProof('GET', self::URI, $token)
            ),
            'invalid_request',
            'DPoP error="invalid_request", error_description="The request is missing a required parameter, includes an '
            . 'invalid parameter value, includes a parameter more than once, or is otherwise malformed.", algs="ES256"',
            'Multiple methods',
            400
        );
    }

    public function testRequestWithoutCredentials(): void
    {
        $this->assertRejected($this->createServer(), self::createRequest(null), 'access_denied', self::CHALLENGE);
        $this->assertRejected($this->createServer(false), self::createRequest(null), 'access_denied', null);
        $this->assertRejected(
            $this->createServer(challenge: new DPoPChallenge('api', ['read'])),
            self::createRequest(null),
            'access_denied',
            'DPoP realm="api", scope="read", algs="ES256"'
        );
    }

    public function testRequired(): void
    {
        $server = $this->createServer(required: true);

        foreach ([null, 'Bearer ' . $this->createToken(null), 'Basic YTpi'] as $authorization) {
            $this->assertRejected($server, self::createRequest($authorization), 'access_denied', self::CHALLENGE, 'DPoP scheme');
        }

        $validated = $server->validateAuthenticatedRequest($this->createBoundRequest($this->createToken($this->key)));
        self::assertSame('token', $validated->getAttribute('oauth_access_token_id'));
    }

    public function testNonce(): void
    {
        $middleware = new ResourceServerMiddleware($this->createServer(nonceRepository: new FixedDPoPNonceRepository()));
        $token = $this->createToken($this->key);
        $next = static fn (ServerRequestInterface $request, ResponseInterface $response): ResponseInterface => $response;

        $response = $middleware($this->createBoundRequest($token), new Response(), $next);
        self::assertSame(401, $response->getStatusCode());
        self::assertSame('nonce-2', $response->getHeaderLine('DPoP-Nonce'));
        self::assertStringStartsWith('DPoP error="use_dpop_nonce", ', $response->getHeaderLine('WWW-Authenticate'));
        self::assertSame('use_dpop_nonce', json_decode((string) $response->getBody(), true)['error']);

        $proof = $this->key->createResourceProof('GET', self::URI, $token, ['nonce' => 'nonce-2']);
        $response = $middleware(self::createRequest('DPoP ' . $token, $proof), new Response(), $next);
        self::assertSame(200, $response->getStatusCode());
    }

    public function testValidatorThatIgnoresTheConfirmation(): void
    {
        $server = $this->createServer(validator: new class () implements AuthorizationValidatorInterface {
            public function validateAuthorization(ServerRequestInterface $request): ServerRequestInterface
            {
                return $request;
            }
        });
        $failures = 0;

        foreach (['DPoP', 'Bearer'] as $scheme) {
            try {
                $server->validateAuthenticatedRequest(
                    $this->createBoundRequest($this->createToken($this->key), scheme: $scheme)
                );
            } catch (LogicException $exception) {
                self::assertStringContainsString('DPoPTokenBinding::check()', $exception->getMessage());
                ++$failures;
            }
        }

        self::assertSame(2, $failures);
        self::assertSame([], $this->proofRepository->proofs);
    }

    /**
     * @return iterable<string, array{mixed, bool, bool}>
     */
    public static function confirmationProvider(): iterable
    {
        $thumbprint = '0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I';

        // Confirmation, accepted with the DPoP scheme, accepted with another scheme
        yield 'none' => [null, false, true];
        yield 'other method' => [['x5t#S256' => 'a'], false, false];
        yield 'bound in two ways' => [['jkt' => $thumbprint, 'x5t#S256' => 'a'], false, false];
        yield 'other method, as an object' => [(object) ['x5t#S256' => 'a'], false, false];
        yield 'list' => [['a'], false, false];
        yield 'string' => ['a', false, false];
        yield 'false' => [false, false, false];
        yield 'bound' => [['jkt' => $thumbprint], true, false];
        yield 'bound, as an object' => [(object) ['jkt' => $thumbprint], true, false];
        yield 'empty object' => [new stdClass(), false, true];
        yield 'another key' => [['jkt' => 'a'], false, false];
        yield 'empty' => [['jkt' => ''], false, false];
        yield 'null' => [['jkt' => null], false, false];
        yield 'array' => [['jkt' => [$thumbprint]], false, false];
    }

    #[DataProvider('confirmationProvider')]
    public function testTokenBinding(mixed $confirmation, bool $acceptedWithProof, bool $acceptedWithoutProof): void
    {
        $request = self::createRequest(null);
        $proven = $request->withAttribute(
            DPoPTokenBinding::class,
            new DPoPTokenBinding('0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I')
        );
        $unproven = $request->withAttribute(DPoPTokenBinding::class, new DPoPTokenBinding(null));

        foreach ([[$proven, $acceptedWithProof], [$unproven, $acceptedWithoutProof], [$request, $acceptedWithoutProof]] as [$checkedRequest, $accepted]) {
            try {
                DPoPTokenBinding::check($checkedRequest, $confirmation);
                self::assertTrue($accepted);
            } catch (OAuthServerException $exception) {
                self::assertFalse($accepted);
                self::assertSame('access_denied', $exception->getErrorType());
            }
        }
    }

    private function createServerThatThrows(OAuthServerException $exception): ResourceServer
    {
        $validator = $this->createMock(AuthorizationValidatorInterface::class);
        $validator->method('validateAuthorization')->willThrowException($exception);

        return $this->createServer(validator: $validator);
    }

    public function testErrorsOfACustomValidator(): void
    {
        $request = $this->createBoundRequest($this->createToken($this->key));

        $this->assertRejected(
            $this->createServerThatThrows(new OAuthServerException('Not allowed', 1, 'insufficient_scope', 403)),
            $request,
            'insufficient_scope',
            'DPoP error="insufficient_scope", error_description="Not allowed", algs="ES256"',
            status: 403
        );

        $server = $this->createServerThatThrows(new OAuthServerException("Not\r\nallowed", 1, 'custom', 401));
        $this->assertRejected($server, $request, 'custom', 'DPoP error="custom", algs="ES256"');

        $server = $this->createServerThatThrows(OAuthServerException::serverError('Database'));
        $this->assertRejected($server, $request, 'server_error', null, status: 500);
    }

    public function testErrorTypeThatIsNotAllowedInTheHeaderIsLeftOut(): void
    {
        $request = $this->createBoundRequest($this->createToken($this->key));

        foreach ([$request, self::createRequest('Bearer abc')] as $rejected) {
            $server = $this->createServerThatThrows(new OAuthServerException('Not allowed', 1, 'a "b"', 401));
            $this->assertRejected($server, $rejected, 'a "b"', self::CHALLENGE);
        }
    }

    public function testChangedPayloadIsKept(): void
    {
        $exception = OAuthServerException::accessDenied('internal hint');
        $server = $this->createServerThatThrows($exception);
        $request = $this->createBoundRequest($this->createToken($this->key));

        $this->assertRejected($server, $request, 'invalid_token', self::INVALID_TOKEN_CHALLENGE, 'internal hint');

        $exception->setPayload(['error' => 'access_denied', 'trace_id' => '42']);

        try {
            $server->validateAuthenticatedRequest($request);
            self::fail('The request was accepted');
        } catch (OAuthServerException $rejection) {
            self::assertSame($exception, $rejection->getPrevious());
            self::assertSame(['error' => 'invalid_token', 'trace_id' => '42'], $rejection->getPayload());
            self::assertSame('DPoP error="invalid_token", algs="ES256"', $rejection->getHttpHeaders()['WWW-Authenticate']);
        }
    }

    public function testSubclassOfTheExceptionIsKept(): void
    {
        $exceptions = [
            self::CHALLENGE => new class ('Locked', 50, 'access_denied', 401) extends OAuthServerException {
            },
            'DPoP error="invalid_token", error_description="Locked", algs="ES256"' => new class ('Locked', 50, 'invalid_token', 401) extends OAuthServerException {
            },
        ];

        foreach ($exceptions as $challenge => $exception) {
            $server = $this->createServerThatThrows($exception);

            try {
                $server->validateAuthenticatedRequest($this->createBoundRequest($this->createToken($this->key)));
                self::fail('The request was accepted');
            } catch (OAuthServerException $rejection) {
                self::assertSame($exception, $rejection);
                self::assertSame($challenge, $rejection->getHttpHeaders()['WWW-Authenticate']);
            }
        }
    }

    public function testForbiddenRequestWithTokenGetsNoChallenge(): void
    {
        $server = $this->createServerThatThrows(new OAuthServerException('Not allowed', 9, 'access_denied', 403));

        foreach (['DPoP', 'Bearer'] as $scheme) {
            $request = $this->createBoundRequest($this->createToken($this->key), scheme: $scheme);
            $this->assertRejected($server, $request, 'access_denied', null, status: 403);
        }
    }

    public function testErrorsThatAreNotAboutCredentialsGetNoChallenge(): void
    {
        $request = self::createRequest('Bearer ' . $this->createToken(null));

        foreach (
            [
                [new OAuthServerException('Not allowed', 1, 'insufficient_scope', 403), 403],
                [OAuthServerException::serverError('Database'), 500],
                [new OAuthServerException('Log in', 1, 'login', 401, null, 'https://login.example.com'), 401],
            ] as [$exception, $status]
        ) {
            $this->assertRejected($this->createServerThatThrows($exception), $request, $exception->getErrorType(), null, status: $status);
        }
    }

    public function testOtherConfirmationMethods(): void
    {
        $certificate = ['x5t#S256' => 'a'];
        $unproven = self::createRequest(null);
        $proven = $unproven->withAttribute(DPoPTokenBinding::class, new DPoPTokenBinding('b'));

        DPoPTokenBinding::check($unproven, $certificate, ['x5t#S256']);
        DPoPTokenBinding::check($proven, [...$certificate, 'jkt' => 'b'], ['x5t#S256']);

        // The application only takes care of the certificate
        foreach ([[$unproven, [...$certificate, 'jkt' => 'b']], [$proven, $certificate], [$unproven, ['kid' => 'c']]] as [$request, $confirmation]) {
            try {
                DPoPTokenBinding::check($request, $confirmation, ['x5t#S256']);
                self::fail('The token was accepted');
            } catch (OAuthServerException $exception) {
                self::assertSame('access_denied', $exception->getErrorType());
            }
        }
    }

    public function testBearerTokenValidatorRejectsOtherConfirmationMethods(): void
    {
        $configuration = Configuration::forAsymmetricSigner(
            new Sha256(),
            InMemory::file(__DIR__ . '/../Stubs/private.key'),
            InMemory::file(__DIR__ . '/../Stubs/public.key')
        );
        $token = $configuration->builder()
            ->identifiedBy('token')
            ->permittedFor('client')
            ->relatedTo('user')
            ->withClaim('scopes', [])
            ->withClaim('cnf', ['x5t#S256' => 'a'])
            ->getToken($configuration->signer(), $configuration->signingKey())
            ->toString();
        $request = self::createRequest('Bearer ' . $token);

        $this->assertRejected($this->createServer(false), $request, 'access_denied', null, 'not supported');
        $this->assertRejected($this->createServer(), $request, 'access_denied', self::CHALLENGE, 'not supported');

        $validator = new BearerTokenValidator($this->createMock(AccessTokenRepositoryInterface::class));
        $validator->setOtherConfirmationMethods(['x5t#S256']);

        foreach ([true, false] as $enabled) {
            $validated = $this->createServer($enabled, validator: $validator)->validateAuthenticatedRequest($request);
            self::assertSame('token', $validated->getAttribute('oauth_access_token_id'));
        }
    }

    public function testStaleAttributeIsRemoved(): void
    {
        $request = self::createRequest('Bearer ' . $this->createToken(null))->withAttribute('oauth_dpop_jkt', 'stale');
        $customValidator = new class () implements AuthorizationValidatorInterface {
            public function validateAuthorization(ServerRequestInterface $request): ServerRequestInterface
            {
                DPoPTokenBinding::check($request, null);

                return $request;
            }
        };

        foreach ([$this->createServer(), $this->createServer(false), $this->createServer(validator: $customValidator)] as $server) {
            self::assertArrayNotHasKey('oauth_dpop_jkt', $server->validateAuthenticatedRequest($request)->getAttributes());
        }
    }
}
