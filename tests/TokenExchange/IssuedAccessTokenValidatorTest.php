<?php

declare(strict_types=1);

namespace LeagueTests\TokenExchange;

use DateInterval;
use DateTimeImmutable;
use Laminas\Diactoros\ServerRequest;
use League\OAuth2\Server\CryptKey;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\Repositories\AccessTokenRepositoryInterface;
use League\OAuth2\Server\TokenExchange\IssuedAccessTokenValidator;
use League\OAuth2\Server\TokenExchange\ValidatedToken;
use LeagueTests\Stubs\AccessTokenEntity;
use LeagueTests\Stubs\ClientEntity;
use LeagueTests\Stubs\ScopeEntity;
use LogicException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;
use RuntimeException;

use function base64_encode;
use function chmod;
use function explode;
use function file_get_contents;
use function hash_hmac;
use function openssl_pkey_get_details;
use function openssl_pkey_new;
use function random_bytes;
use function str_repeat;
use function time;

class IssuedAccessTokenValidatorTest extends TestCase
{
    public function setUp(): void
    {
        chmod(__DIR__ . '/../Stubs/public.key', 0600);
        chmod(__DIR__ . '/../Stubs/private.key', 0600);
    }

    /**
     * @param non-empty-string $token
     */
    private function validate(string $token, bool $revoked = false, ?DateInterval $leeway = null): ValidatedToken
    {
        $repository = $this->createMock(AccessTokenRepositoryInterface::class);
        $repository->method('isAccessTokenRevoked')->willReturn($revoked);

        return (new IssuedAccessTokenValidator($repository, 'file://' . __DIR__ . '/../Stubs/public.key', $leeway))
            ->validateToken($token, new ServerRequest());
    }

    public function testTokenOfTheAccessTokenTrait(): void
    {
        $client = new ClientEntity();
        $client->setIdentifier('frontend');
        $scope = new ScopeEntity();
        $scope->setIdentifier('read');

        $entity = new AccessTokenEntity();
        $entity->setIdentifier('token-id');
        $entity->setClient($client);
        $entity->setUserIdentifier('user1');
        $entity->addScope($scope);
        $entity->setExpiryDateTime($expiry = new DateTimeImmutable('+1 hour'));
        $entity->setPrivateKey(new CryptKey('file://' . __DIR__ . '/../Stubs/private.key'));

        $jwt = $entity->toString();
        self::assertNotSame('', $jwt);
        $token = $this->validate($jwt);

        self::assertSame('user1', $token->getSubject());
        self::assertFalse($token->representsClient());
        self::assertSame('frontend', $token->getClientIdentifier());
        self::assertSame(['read'], $token->getScopes());
        self::assertSame($expiry->getTimestamp(), $token->getExpiryDateTime()?->getTimestamp());
        self::assertSame('token-id', $token->getIdentifier());
        self::assertNull($token->getIssuer());
        self::assertSame([], $token->getResources());
        self::assertNull($token->getActor());
        self::assertNull($token->getMayAct());
        self::assertNull($token->getConfirmation());
    }

    public function testClaims(): void
    {
        $token = $this->validate(JwtFactory::create([
            'sub' => 'frontend',
            'exp' => null,
            'resource' => 'https://api.example.com/',
            'act' => ['sub' => 'b', 'act' => ['sub' => 'a']],
            'may_act' => ['sub' => 'c'],
            'cnf' => ['jkt' => 'thumbprint'],
            'acr' => 'high',
        ]));

        self::assertTrue($token->representsClient());
        self::assertNull($token->getExpiryDateTime());
        self::assertSame(['https://api.example.com/'], $token->getResources());
        self::assertSame(['sub' => 'b', 'act' => ['sub' => 'a']], $token->getActor()?->toClaim());
        self::assertSame(['sub' => 'c'], $token->getMayAct());
        self::assertSame(['jkt' => 'thumbprint'], $token->getConfirmation());
        self::assertSame('high', $token->getClaims()['acr']);
    }

    public function testJwtProfileToken(): void
    {
        $token = $this->validate(JwtFactory::create(
            [
                'aud' => ['https://api.example.com/'],
                'client_id' => 'frontend',
                'iss' => 'https://as.example.com',
                'scope' => 'read write',
                'scopes' => null,
                'nbf' => null,
            ],
            ['typ' => 'at+JWT']
        ));

        self::assertSame('frontend', $token->getClientIdentifier());
        self::assertSame(['read', 'write'], $token->getScopes());
        self::assertSame(['https://api.example.com/'], $token->getResources());
        self::assertSame('https://as.example.com', $token->getIssuer());
    }

    /**
     * @param array<string, mixed> $claims
     */
    #[TestWith([['iss' => 'https://as.example.com'], true])]
    #[TestWith([['iss' => 'https://as.example.com/'], false])]
    #[TestWith([['iss' => 'https://tenant-b.example.com'], false])]
    #[TestWith([['iss' => ['https://as.example.com']], false])]
    #[TestWith([['iss' => ''], false])]
    #[TestWith([[], false])]
    public function testExpectedIssuer(array $claims, bool $accepted): void
    {
        $repository = $this->createMock(AccessTokenRepositoryInterface::class);
        $repository->expects(self::exactly($accepted ? 2 : 0))->method('isAccessTokenRevoked')->willReturn(false);
        $validator = new IssuedAccessTokenValidator(
            $repository,
            'file://' . __DIR__ . '/../Stubs/public.key',
            issuer: 'https://as.example.com'
        );
        $tokens = [
            JwtFactory::create($claims),
            JwtFactory::create($claims + ['client_id' => 'frontend', 'scope' => 'read'], ['typ' => 'at+jwt']),
        ];

        foreach ($tokens as $token) {
            try {
                self::assertSame('user1', $validator->validateToken($token, new ServerRequest())->getSubject());
                self::assertTrue($accepted, 'The token was accepted');
            } catch (OAuthServerException $exception) {
                self::assertFalse($accepted, 'The token was rejected');
                self::assertSame('The token was not issued by this authorization server', $exception->getHint());
            }
        }
    }

    public function testConfirmationOfAnyTypeMeansBound(): void
    {
        self::assertSame([], $this->validate(JwtFactory::create(['cnf' => 'x']))->getConfirmation());
        self::assertSame([], $this->validate(JwtFactory::create(['cnf' => []]))->getConfirmation());
    }

    /**
     * @return iterable<string, array{non-empty-string}>
     */
    public static function invalidTokenProvider(): iterable
    {
        $valid = JwtFactory::create();
        [$headers, $claims, $signature] = explode('.', $valid);
        $publicKey = (string) file_get_contents(__DIR__ . '/../Stubs/public.key');
        $hmacPayload = JwtFactory::encode('{"typ":"JWT","alg":"HS256"}') . '.' . $claims;

        yield 'opaque, such as an encrypted refresh token' => [base64_encode(random_bytes(200))];
        yield 'no JSON' => ['a.b.c'];
        yield 'JSON scalar' => [JwtFactory::sign('1', '2')];
        yield 'null bytes' => ["\0.\0.\0"];
        yield 'deep JSON' => [JwtFactory::sign('{"alg":"RS256"}', str_repeat('[', 2000) . str_repeat(']', 2000))];
        yield 'too long' => [JwtFactory::create(['x' => str_repeat('a', 70000)])];
        yield 'encrypted' => ['a.b.c.d.e'];
        yield 'no signature' => [$headers . '.' . $claims . '.'];
        yield 'alg none' => [JwtFactory::encode('{"typ":"JWT","alg":"none"}') . '.' . $claims . '.' . $signature];
        yield 'public key as HMAC secret' => [
            $hmacPayload . '.' . JwtFactory::encode(hash_hmac('sha256', $hmacPayload, $publicKey, true)),
        ];
        yield 'changed claims' => [$headers . '.' . JwtFactory::encode('{"sub":"admin"}') . '.' . $signature];
        yield 'critical header' => [JwtFactory::create([], ['crit' => ['b64'], 'b64' => false])];
        yield 'date is an object' => [JwtFactory::create(['exp' => ['x' => 1]])];
        yield 'date is text' => [JwtFactory::create(['exp' => 'soon'])];
        yield 'date is infinite' => [JwtFactory::sign('{"alg":"RS256"}', '{"exp":1e999}')];
        yield 'ID token' => [JwtFactory::create(['scopes' => null, 'nonce' => 'x'])];
        yield 'other type' => [JwtFactory::create(['client_id' => 'frontend'], ['typ' => 'logout+jwt'])];
        yield 'type is a list' => [JwtFactory::create([], ['typ' => ['JWT']])];
        yield 'JWT profile without client' => [JwtFactory::create([], ['typ' => 'at+jwt'])];
        yield 'no jti' => [JwtFactory::create(['jti' => null])];
        yield 'jti is a list' => [JwtFactory::create(['jti' => ['a']])];
        yield 'no subject' => [JwtFactory::create(['sub' => null])];
        yield 'empty subject' => [JwtFactory::create(['sub' => ''])];
        yield 'subject is a number' => [JwtFactory::create(['sub' => 1])];
        yield 'no audience' => [JwtFactory::create(['aud' => null])];
        yield 'empty audience' => [JwtFactory::create(['aud' => []])];
        yield 'audience is nested' => [JwtFactory::create(['aud' => [['a']]])];
        yield 'scopes are a number' => [JwtFactory::create(['scopes' => 1])];
        yield 'scopes are nested' => [JwtFactory::create(['scopes' => [['read']]])];
        yield 'resource is a number' => [JwtFactory::create(['resource' => 1])];
        yield 'issuer is a list' => [JwtFactory::create(['iss' => ['x']])];
        yield 'actor is a string' => [JwtFactory::create(['act' => 'admin'])];
        yield 'actor is empty' => [JwtFactory::create(['act' => []])];
        yield 'actor is a list' => [JwtFactory::create(['act' => ['admin']])];
        yield 'nested actor is null' => [JwtFactory::create(['act' => ['sub' => 'a', 'act' => null]])];
        yield 'may_act is a string' => [JwtFactory::create(['may_act' => 'admin'])];
        yield 'may_act is empty' => [JwtFactory::create(['may_act' => []])];
    }

    /**
     * @param non-empty-string $token
     */
    #[DataProvider('invalidTokenProvider')]
    public function testInvalidToken(string $token): void
    {
        $this->expectException(OAuthServerException::class);

        $this->validate($token);
    }

    #[TestWith(['exp', -1])]
    #[TestWith(['nbf', 100])]
    #[TestWith(['iat', 100])]
    public function testTokenOutsideOfItsValidityPeriod(string $claim, int $offset): void
    {
        $token = JwtFactory::create([$claim => time() + $offset]);

        $this->expectException(OAuthServerException::class);

        $this->validate($token);
    }

    public function testRevokedToken(): void
    {
        $this->expectException(OAuthServerException::class);

        $this->validate(JwtFactory::create(), revoked: true);
    }

    public function testOtherKey(): void
    {
        $repository = $this->createMock(AccessTokenRepositoryInterface::class);
        $repository->expects(self::never())->method('isAccessTokenRevoked');

        $key = openssl_pkey_new(['private_key_bits' => 2048]);
        self::assertNotFalse($key);
        $details = openssl_pkey_get_details($key);
        self::assertIsArray($details);

        $validator = new IssuedAccessTokenValidator($repository, new CryptKey($details['key'], null, false));

        $this->expectException(OAuthServerException::class);

        $validator->validateToken(JwtFactory::create(), new ServerRequest());
    }

    public function testLeewayDoesNotApplyToExpiredTokens(): void
    {
        $leeway = new DateInterval('PT1M');

        self::assertSame('user1', $this->validate(JwtFactory::create(['nbf' => time() + 30]), leeway: $leeway)->getSubject());

        $this->expectException(OAuthServerException::class);

        $this->validate(JwtFactory::create(['exp' => time() - 1]), leeway: $leeway);
    }

    public function testNegativeLeewayIsRefused(): void
    {
        $this->expectException(LogicException::class);
        $this->expectExceptionMessage('The leeway cannot be negative');

        new IssuedAccessTokenValidator(
            self::createStub(AccessTokenRepositoryInterface::class),
            'file://' . __DIR__ . '/../Stubs/public.key',
            DateInterval::createFromDateString('-30 seconds')
        );
    }

    public function testRepositoryFailureIsNotHidden(): void
    {
        $repository = $this->createMock(AccessTokenRepositoryInterface::class);
        $repository->method('isAccessTokenRevoked')->willThrowException(new RuntimeException('Database is down'));

        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('Database is down');

        (new IssuedAccessTokenValidator($repository, 'file://' . __DIR__ . '/../Stubs/public.key'))
            ->validateToken(JwtFactory::create(), new ServerRequest());
    }
}
