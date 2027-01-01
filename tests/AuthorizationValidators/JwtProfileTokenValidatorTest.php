<?php

declare(strict_types=1);

namespace LeagueTests\AuthorizationValidators;

use DateInterval;
use DateTimeImmutable;
use Laminas\Diactoros\Response;
use Laminas\Diactoros\ServerRequest;
use League\OAuth2\Server\AuthorizationValidators\JwtProfileTokenValidator;
use League\OAuth2\Server\CryptKey;
use League\OAuth2\Server\CryptKeyInterface;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\Repositories\AccessTokenRepositoryInterface;
use League\OAuth2\Server\ResourceServer;
use LeagueTests\Stubs\AccessTokenEntity;
use LeagueTests\Stubs\ClientEntity;
use LogicException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use RuntimeException;

use function array_diff_key;
use function array_filter;
use function array_merge;
use function base64_encode;
use function explode;
use function file_get_contents;
use function hash_hmac;
use function json_encode;
use function openssl_pkey_new;
use function openssl_sign;
use function rtrim;
use function str_repeat;
use function strtr;
use function time;

class JwtProfileTokenValidatorTest extends TestCase
{
    private const ISSUER = 'https://as.example.com/';
    private const RESOURCE = 'https://rs.example.com/';
    private const PUBLIC_KEY = 'file://' . __DIR__ . '/../Stubs/public.key';

    /**
     * @return iterable<string, array{string}>
     */
    public static function provideAcceptedTypes(): iterable
    {
        yield 'short form' => ['at+jwt'];
        yield 'full media type' => ['application/at+jwt'];
        yield 'case of the RFC 9068 example' => ['at+JWT'];
        yield 'full media type in other case' => ['Application/AT+JWT'];
    }

    #[DataProvider('provideAcceptedTypes')]
    public function testAcceptsValidToken(string $type): void
    {
        $request = $this->validate($this->sign($this->claims(['scope' => 'read write']), ['typ' => $type]));

        self::assertSame([
            'oauth_access_token_id' => 'token-id',
            'oauth_client_id' => 'client-id',
            'oauth_user_id' => 'user-id',
            'oauth_scopes' => ['read', 'write'],
            'oauth_audience' => [self::RESOURCE],
        ], $request->getAttributes());
    }

    public function testAcceptsAudienceListContainingThisResourceServer(): void
    {
        $request = $this->validate($this->sign($this->claims(['aud' => ['https://other.example', self::RESOURCE]])));

        self::assertSame(['https://other.example', self::RESOURCE], $request->getAttribute('oauth_audience'));
        self::assertSame('client-id', $request->getAttribute('oauth_client_id'));
    }

    public function testScopesAreEmptyWithoutScopeClaim(): void
    {
        self::assertSame([], $this->validate($this->sign($this->claims()))->getAttribute('oauth_scopes'));
        self::assertSame([], $this->validate($this->sign($this->claims(['scope' => ''])))->getAttribute('oauth_scopes'));
    }

    public function testAdditionalSpacesInTheScopeAreIgnored(): void
    {
        $request = $this->validate($this->sign($this->claims(['scope' => ' read  write '])));

        self::assertSame(['read', 'write'], $request->getAttribute('oauth_scopes'));
    }

    public function testBearerSchemeIsCaseInsensitive(): void
    {
        $request = (new ServerRequest())->withHeader('authorization', 'bEaReR ' . $this->sign($this->claims()));

        self::assertSame('token-id', $this->createValidator()->validateAuthorization($request)->getAttribute('oauth_access_token_id'));
    }

    public function testRejectsTokenInDefaultFormat(): void
    {
        // The client ID equals the identifier of the resource server, so that only the format differs
        $client = new ClientEntity();
        $client->setIdentifier(self::RESOURCE);

        $token = new AccessTokenEntity();
        $token->setIdentifier('token-id');
        $token->setClient($client);
        $token->setUserIdentifier('user-id');
        $token->setExpiryDateTime((new DateTimeImmutable())->add(new DateInterval('PT1H')));
        $token->setPrivateKey(new CryptKey('file://' . __DIR__ . '/../Stubs/private.key', null, false));

        $this->assertRejected($token->toString(), 'Access token is not of the type at+jwt');
    }

    /**
     * @return iterable<string, array{array<string, mixed>, string}>
     */
    public static function provideInvalidHeaders(): iterable
    {
        $type = 'Access token is not of the type at+jwt';

        yield 'JWT' => [['typ' => 'JWT'], $type];
        yield 'missing typ' => [['typ' => null], $type];
        yield 'other typ' => [['typ' => 'logout+jwt'], $type];
        yield 'typ with suffix' => [['typ' => 'at+jwt2'], $type];
        yield 'typ with whitespace' => [['typ' => 'at+jwt '], $type];
        yield 'typ of other top-level type' => [['typ' => 'text/at+jwt'], $type];
        yield 'typ as list' => [['typ' => ['at+jwt']], $type];
        yield 'RS512 header' => [['alg' => 'RS512'], 'Access token could not be verified'];
        yield 'missing alg' => [['alg' => null], 'Access token could not be verified'];
    }

    /**
     * @param array<string, mixed> $header
     */
    #[DataProvider('provideInvalidHeaders')]
    public function testRejectsInvalidHeader(array $header, string $hint): void
    {
        $this->assertRejected($this->sign($this->claims(), $header), $hint);
    }

    public function testRejectsCriticalHeaders(): void
    {
        $this->assertRejected($this->sign($this->claims(), ['crit' => ['b64'], 'b64' => false]));
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function provideNoneAlgorithms(): iterable
    {
        yield 'none' => ['none'];
        yield 'None' => ['None'];
        yield 'NONE' => ['NONE'];
    }

    #[DataProvider('provideNoneAlgorithms')]
    public function testRejectsUnsignedToken(string $algorithm): void
    {
        $payload = $this->encodePayload($this->claims(), ['alg' => $algorithm]);

        $this->assertRejected($payload . '.');
        $this->assertRejected($payload . '.' . $this->base64Url('signature'), 'Access token could not be verified');
    }

    public function testRejectsHmacSignatureMadeWithThePublicKey(): void
    {
        $publicKey = (string) file_get_contents(self::PUBLIC_KEY);

        foreach (['HS256', 'RS256'] as $algorithm) {
            $payload = $this->encodePayload($this->claims(), ['alg' => $algorithm]);
            $signature = hash_hmac('sha256', $payload, $publicKey, true);

            $this->assertRejected($payload . '.' . $this->base64Url($signature), 'Access token could not be verified');
        }
    }

    public function testRejectsSignatureOfAnotherKey(): void
    {
        $key = openssl_pkey_new(['private_key_bits' => 2048]);
        self::assertNotFalse($key);

        $payload = $this->encodePayload($this->claims());
        openssl_sign($payload, $signature, $key, 'sha256');

        $this->assertRejected($payload . '.' . $this->base64Url($signature), 'Access token could not be verified');
    }

    public function testRejectsModifiedClaims(): void
    {
        [$header, , $signature] = explode('.', $this->sign($this->claims()));
        [, $claims] = explode('.', $this->encodePayload($this->claims(['sub' => 'admin'])));

        $this->assertRejected($header . '.' . $claims . '.' . $signature, 'Access token could not be verified');
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function provideRequiredClaims(): iterable
    {
        foreach (['iss', 'exp', 'aud', 'sub', 'client_id', 'iat', 'jti'] as $name) {
            yield $name => [$name];
        }
    }

    #[DataProvider('provideRequiredClaims')]
    public function testRejectsMissingRequiredClaim(string $name): void
    {
        $this->assertRejected($this->sign(array_diff_key($this->claims(), [$name => true])));
    }

    /**
     * @return iterable<string, array{array<string, mixed>, string|null}>
     */
    public static function provideInvalidClaims(): iterable
    {
        $unverified = 'Access token could not be verified';

        yield 'other issuer' => [['iss' => 'https://evil.example/'], $unverified];
        yield 'issuer without trailing slash' => [['iss' => 'https://as.example.com'], $unverified];
        yield 'issuer in other case' => [['iss' => 'https://AS.example.com/'], $unverified];
        yield 'issuer as list' => [['iss' => [self::ISSUER]], $unverified];
        yield 'other audience' => [['aud' => 'https://other.example'], $unverified];
        yield 'other audiences' => [['aud' => ['https://other.example', self::RESOURCE . 'path']], $unverified];
        yield 'client as audience' => [['aud' => 'client-id'], $unverified];
        yield 'empty audience list' => [['aud' => []], $unverified];
        yield 'audience as object' => [['aud' => ['a' => self::RESOURCE]], null];
        yield 'audience with number' => [['aud' => [self::RESOURCE, 1]], null];
        yield 'audience with empty value' => [['aud' => [self::RESOURCE, '']], 'Access token has a missing or malformed "aud" claim'];
        yield 'numeric subject' => [['sub' => 42], 'Access token has a missing or malformed "sub" claim'];
        yield 'empty subject' => [['sub' => ''], 'Access token has a missing or malformed "sub" claim'];
        yield 'client_id as list' => [['client_id' => ['client-id']], 'Access token has a missing or malformed "client_id" claim'];
        yield 'numeric jti' => [['jti' => 1], 'Access token has a missing or malformed "jti" claim'];
        yield 'scope as list' => [['scope' => ['read']], 'Access token has a missing or malformed "scope" claim'];
        yield 'exp as string' => [['exp' => '99999999999'], 'Access token has a missing or malformed "exp" claim'];
        yield 'exp as text' => [['exp' => 'secret-content'], 'Access token could not be parsed'];
        yield 'exp as list' => [['exp' => []], 'Access token could not be parsed'];
        yield 'iat as string' => [['iat' => '1'], 'Access token has a missing or malformed "iat" claim'];
    }

    /**
     * @param array<string, mixed> $claims
     */
    #[DataProvider('provideInvalidClaims')]
    public function testRejectsInvalidClaims(array $claims, ?string $hint): void
    {
        $this->assertRejected($this->sign($this->claims($claims)), $hint);
    }

    public function testRejectsTokenOutsideOfItsLifetime(): void
    {
        $hint = 'Access token is expired or not valid yet';

        $this->assertRejected($this->sign($this->claims(['exp' => time()])), $hint);
        $this->assertRejected($this->sign($this->claims(['exp' => time() - 10])), $hint);
        $this->assertRejected($this->sign($this->claims(['iat' => time() + 60])), $hint);
        $this->assertRejected($this->sign($this->claims(['nbf' => time() + 60])), $hint);
    }

    public function testLeewayAppliesToAllDates(): void
    {
        $leeway = new DateInterval('PT30S');

        foreach ([['exp' => time() - 10], ['iat' => time() + 10], ['nbf' => time() + 10]] as $claims) {
            self::assertSame('token-id', $this->validate($this->sign($this->claims($claims)), $leeway)->getAttribute('oauth_access_token_id'));
        }

        foreach ([['exp' => time() - 31], ['iat' => time() + 60], ['nbf' => time() + 60]] as $claims) {
            $this->assertRejected($this->sign($this->claims($claims)), 'Access token is expired or not valid yet', $leeway);
        }
    }

    public function testRejectsRevokedToken(): void
    {
        $repository = $this->createMock(AccessTokenRepositoryInterface::class);
        $repository->expects(self::once())->method('isAccessTokenRevoked')->with('token-id')->willReturn(true);

        $validator = new JwtProfileTokenValidator($repository, self::PUBLIC_KEY, self::ISSUER, self::RESOURCE);

        try {
            $validator->validateAuthorization($this->createRequest($this->sign($this->claims())));
        } catch (OAuthServerException $exception) {
            self::assertSame('invalid_token', $exception->getErrorType());
            self::assertSame('Access token has been revoked', $exception->getHint());

            return;
        }

        self::fail('The revoked token was accepted');
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function provideMalformedTokens(): iterable
    {
        yield 'opaque' => ['secret-content'];
        yield 'two parts' => ['secret-content.secret-content'];
        yield 'not JSON' => ['secret-content.secret-content.secret-content'];
        yield 'not base64' => ['secret_*.secret_*.secret_*'];
        yield 'many parts' => ['secret-content' . str_repeat('.a', 10)];
    }

    #[DataProvider('provideMalformedTokens')]
    public function testRejectsMalformedToken(string $jwt): void
    {
        $this->assertRejected($jwt, 'Access token could not be parsed');
    }

    /**
     * @return iterable<string, array{array<non-empty-string, string|string[]>, string}>
     */
    public static function provideRequestsWithoutToken(): iterable
    {
        yield 'no header' => [[], 'Missing "Authorization" header'];
        yield 'empty header' => [['Authorization' => ''], 'Missing "Bearer" token'];
        yield 'no token' => [['Authorization' => 'Bearer '], 'Missing "Bearer" token'];
        yield 'other scheme' => [['Authorization' => 'Basic abc'], 'Missing "Bearer" token'];
        yield 'no scheme' => [['Authorization' => 'a.b.c'], 'Missing "Bearer" token'];
        yield 'two headers' => [['Authorization' => ['Bearer a.b.c', 'Bearer d.e.f']], 'Missing "Bearer" token'];
    }

    /**
     * @param array<non-empty-string, string|string[]> $headers
     */
    #[DataProvider('provideRequestsWithoutToken')]
    public function testRequestWithoutTokenIsDeniedAsByTheDefaultValidator(array $headers, string $hint): void
    {
        try {
            $this->createValidator()->validateAuthorization(new ServerRequest(headers: $headers));
        } catch (OAuthServerException $exception) {
            self::assertSame('access_denied', $exception->getErrorType());
            self::assertSame(401, $exception->getHttpStatusCode());
            self::assertSame($hint, $exception->getHint());

            return;
        }

        self::fail('The request was accepted');
    }

    public function testResourceServerUsesTheValidatorWithItsOwnKey(): void
    {
        $server = new ResourceServer(
            self::createStub(AccessTokenRepositoryInterface::class),
            self::PUBLIC_KEY,
            $this->createValidator()
        );

        $request = $server->validateAuthenticatedRequest($this->createRequest($this->sign($this->claims())));

        self::assertSame('token-id', $request->getAttribute('oauth_access_token_id'));
    }

    public function testRejectsEmptyConfiguration(): void
    {
        $repository = self::createStub(AccessTokenRepositoryInterface::class);
        $configurations = [
            'The expected issuer cannot be empty' => ['', self::RESOURCE, null],
            'The resource server identifier cannot be empty' => [self::ISSUER, '', null],
            'The leeway cannot be negative' => [self::ISSUER, self::RESOURCE, (new DateTimeImmutable('@1'))->diff(new DateTimeImmutable('@0'))],
        ];

        foreach ($configurations as $message => [$issuer, $resource, $leeway]) {
            try {
                new JwtProfileTokenValidator($repository, self::PUBLIC_KEY, $issuer, $resource, $leeway);
                self::fail('The configuration was accepted');
            } catch (LogicException $exception) {
                self::assertSame($message, $exception->getMessage());
            }
        }
    }

    public function testRejectsNegativeRelativeLeeway(): void
    {
        $this->expectException(LogicException::class);
        $this->expectExceptionMessage('The leeway cannot be negative');

        $this->createValidator(DateInterval::createFromDateString('-30 seconds'));
    }

    public function testRejectsEmptyPublicKey(): void
    {
        $key = self::createStub(CryptKeyInterface::class);
        $key->method('getKeyContents')->willReturn('');

        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('Public key is empty');

        new JwtProfileTokenValidator(self::createStub(AccessTokenRepositoryInterface::class), $key, self::ISSUER, self::RESOURCE);
    }

    private function createValidator(?DateInterval $leeway = null, bool $expectRejection = false): JwtProfileTokenValidator
    {
        $repository = $this->createMock(AccessTokenRepositoryInterface::class);
        $repository->expects($expectRejection ? self::never() : self::any())
            ->method('isAccessTokenRevoked')
            ->willReturn(false);

        return new JwtProfileTokenValidator($repository, self::PUBLIC_KEY, self::ISSUER, self::RESOURCE, $leeway);
    }

    private function createRequest(string $jwt): ServerRequest
    {
        return (new ServerRequest())->withHeader('authorization', 'Bearer ' . $jwt);
    }

    private function validate(string $jwt, ?DateInterval $leeway = null): ServerRequest
    {
        $request = $this->createValidator($leeway)->validateAuthorization($this->createRequest($jwt));
        self::assertInstanceOf(ServerRequest::class, $request);

        return $request;
    }

    private function assertRejected(string $jwt, ?string $hint = null, ?DateInterval $leeway = null): void
    {
        try {
            $this->createValidator($leeway, true)->validateAuthorization($this->createRequest($jwt));
        } catch (OAuthServerException $exception) {
            self::assertSame(19, $exception->getCode());
            self::assertSame('invalid_token', $exception->getErrorType());

            if ($hint !== null) {
                self::assertSame($hint, $exception->getHint());
            }

            $response = $exception->generateHttpResponse(new Response());
            self::assertSame(401, $response->getStatusCode());
            self::assertSame('Bearer realm="OAuth", error="invalid_token"', $response->getHeaderLine('WWW-Authenticate'));

            for ($current = $exception; $current !== null; $current = $current->getPrevious()) {
                self::assertStringNotContainsString('secret', $current->getMessage());
                self::assertStringNotContainsString('client-id', $current->getMessage());
                self::assertStringNotContainsString('example', $current->getMessage());
            }

            return;
        }

        self::fail('The token was accepted');
    }

    /**
     * @param array<string, mixed> $claims
     *
     * @return array<string, mixed>
     */
    private function claims(array $claims = []): array
    {
        return array_merge([
            'iss' => self::ISSUER,
            'aud' => self::RESOURCE,
            'sub' => 'user-id',
            'client_id' => 'client-id',
            'jti' => 'token-id',
            'iat' => time() - 60,
            'exp' => time() + 3600,
        ], $claims);
    }

    /**
     * Built by hand, as lcobucci/jwt refuses to build most of the invalid tokens.
     *
     * @param array<string, mixed> $claims
     * @param array<string, mixed> $header A null value leaves the parameter out
     */
    private function encodePayload(array $claims, array $header = []): string
    {
        $header = array_merge(['typ' => 'at+jwt', 'alg' => 'RS256'], $header);
        $header = array_filter($header, static fn (mixed $value): bool => $value !== null);

        return $this->base64Url((string) json_encode($header)) . '.' . $this->base64Url((string) json_encode($claims));
    }

    /**
     * @param array<string, mixed> $claims
     * @param array<string, mixed> $header
     */
    private function sign(array $claims, array $header = []): string
    {
        $payload = $this->encodePayload($claims, $header);
        openssl_sign($payload, $signature, (string) file_get_contents(__DIR__ . '/../Stubs/private.key'), 'sha256');

        return $payload . '.' . $this->base64Url($signature);
    }

    private function base64Url(string $data): string
    {
        return rtrim(strtr(base64_encode($data), '+/', '-_'), '=');
    }
}
