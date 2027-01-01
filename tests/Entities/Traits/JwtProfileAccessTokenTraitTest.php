<?php

declare(strict_types=1);

namespace LeagueTests\Entities\Traits;

use DateInterval;
use DateTimeImmutable;
use Laminas\Diactoros\ServerRequest;
use League\OAuth2\Server\AuthorizationValidators\JwtProfileTokenValidator;
use League\OAuth2\Server\CryptKey;
use League\OAuth2\Server\CryptKeyInterface;
use League\OAuth2\Server\Repositories\AccessTokenRepositoryInterface;
use League\OAuth2\Server\ResourceServer;
use LeagueTests\Stubs\AccessTokenEntity;
use LeagueTests\Stubs\ClientEntity;
use LeagueTests\Stubs\JwtProfileAccessTokenEntity;
use LeagueTests\Stubs\ScopeEntity;
use LogicException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use RuntimeException;

use function array_keys;
use function base64_decode;
use function explode;
use function file_get_contents;
use function json_decode;
use function openssl_verify;
use function sort;
use function strtr;
use function time;

class JwtProfileAccessTokenTraitTest extends TestCase
{
    private const ISSUER = 'https://as.example.com/';
    private const RESOURCE = 'https://rs.example.com/';

    public function testIssuesTheRequiredHeaderAndClaims(): void
    {
        $token = $this->createToken();
        $token->setUserIdentifier('user-id');
        $token->addScope($this->createScope('read'));
        $token->addScope($this->createScope('write:all'));

        $before = time();
        $jwt = $token->toString();
        [$header, $claims] = $this->decode($jwt);

        self::assertSame(['typ' => 'at+jwt', 'alg' => 'RS256'], $header);
        self::assertIsInt($claims['iat']);
        self::assertGreaterThanOrEqual($before, $claims['iat']);
        self::assertLessThanOrEqual(time(), $claims['iat']);
        unset($claims['iat']);
        self::assertEquals([
            'iss' => self::ISSUER,
            'aud' => self::RESOURCE,
            'sub' => 'user-id',
            'jti' => 'token-id',
            'exp' => $token->getExpiryDateTime()->getTimestamp(),
            'client_id' => 'client-id',
            'scope' => 'read write:all',
        ], $claims);

        [$encodedHeader, $encodedClaims, $signature] = explode('.', $jwt);
        self::assertSame(1, openssl_verify(
            $encodedHeader . '.' . $encodedClaims,
            (string) base64_decode(strtr($signature, '-_', '+/'), true),
            (string) file_get_contents(__DIR__ . '/../../Stubs/public.key'),
            'sha256'
        ));
    }

    public function testClientIsTheSubjectWithoutUserAndScopeIsLeftOutWithoutScopes(): void
    {
        [, $claims] = $this->decode($this->createToken()->toString());

        self::assertSame('client-id', $claims['sub']);
        self::assertSame('client-id', $claims['client_id']);

        $names = array_keys($claims);
        sort($names);
        self::assertSame(['aud', 'client_id', 'exp', 'iat', 'iss', 'jti', 'sub'], $names);
    }

    public function testSubjectCanBeOverridden(): void
    {
        $token = new class () extends JwtProfileAccessTokenEntity {
            protected function getSubjectIdentifier(): string
            {
                return $this->getUserIdentifier() ?? 'client:' . $this->getClient()->getIdentifier();
            }
        };

        [, $claims] = $this->decode($this->configure($token)->toString());

        self::assertSame('client:client-id', $claims['sub']);
        self::assertSame('client-id', $claims['client_id']);
    }

    public function testSeveralAudiencesAreIssuedAsListWithoutDuplicates(): void
    {
        $token = $this->createToken();
        $token->setDefaultAudience('https://a.example', 'https://a.example', 'https://b.example');

        [, $claims] = $this->decode($token->toString());

        self::assertSame(['https://a.example', 'https://b.example'], $claims['aud']);
    }

    public function testAudienceCanBeOverridden(): void
    {
        $token = new class () extends JwtProfileAccessTokenEntity {
            /**
             * @return string[]
             */
            public function getAudience(): array
            {
                return ['https://requested.example'];
            }
        };

        [, $claims] = $this->decode($this->configure($token)->toString());

        self::assertSame('https://requested.example', $claims['aud']);
    }

    public function testKeyIdIsOptional(): void
    {
        $token = $this->createToken();
        $token->setKeyId('key-1');

        [$header] = $this->decode($token->toString());

        self::assertSame('key-1', $header['kid'] ?? null);
    }

    public function testIssuesExtraClaims(): void
    {
        $token = $this->createToken();
        $token->extraClaims = ['auth_time' => 1618354090, 'acr' => '1', 'roles' => ['admin']];

        [, $claims] = $this->decode($token->toString());

        self::assertSame(1618354090, $claims['auth_time']);
        self::assertSame('1', $claims['acr']);
        self::assertSame(['admin'], $claims['roles']);
        self::assertSame(self::ISSUER, $claims['iss']);
    }

    /**
     * @return iterable<string, array{non-empty-string}>
     */
    public static function provideReservedClaims(): iterable
    {
        foreach (['iss', 'exp', 'aud', 'sub', 'client_id', 'iat', 'jti', 'nbf', 'scope'] as $name) {
            yield $name => [$name];
        }
    }

    /**
     * @param non-empty-string $name
     */
    #[DataProvider('provideReservedClaims')]
    public function testExtraClaimsCannotReplaceReservedClaims(string $name): void
    {
        $token = $this->createToken();
        $token->extraClaims = [$name => 'replaced'];

        $this->expectException(LogicException::class);
        $this->expectExceptionMessage('The "' . $name . '" claim cannot be set as an extra claim');

        $token->toString();
    }

    public function testMissingIssuerThrows(): void
    {
        $token = $this->configure(new JwtProfileAccessTokenEntity(), false);
        $token->setDefaultAudience(self::RESOURCE);

        $this->expectException(LogicException::class);
        $this->expectExceptionMessage('An issuer must be set');

        $token->toString();
    }

    public function testEmptyIssuerThrows(): void
    {
        $token = $this->createToken();
        $token->setIssuer('');

        $this->expectException(LogicException::class);
        $this->expectExceptionMessage('An issuer must be set');

        $token->toString();
    }

    public function testMissingAudienceThrowsInsteadOfUsingTheClient(): void
    {
        $token = $this->configure(new JwtProfileAccessTokenEntity(), false);
        $token->setIssuer(self::ISSUER);

        $this->expectException(LogicException::class);
        $this->expectExceptionMessage('An audience must be set');

        $token->toString();
    }

    public function testEmptyAudienceValueThrows(): void
    {
        $token = $this->createToken();
        $token->setDefaultAudience(self::RESOURCE, '');

        $this->expectException(LogicException::class);
        $this->expectExceptionMessage('cannot contain an empty value');

        $token->toString();
    }

    public function testScopeThatWouldBecomeSeveralScopesThrows(): void
    {
        foreach (['read admin', "read\n", 'réad', '"'] as $identifier) {
            $token = $this->createToken();
            $token->addScope($this->createScope($identifier));

            try {
                $token->toString();
                self::fail('The scope was accepted');
            } catch (LogicException $exception) {
                self::assertStringContainsString('not allowed in a scope', $exception->getMessage());
            }
        }
    }

    public function testExtraClaimThatIsNotJsonIsNoticedBeforeTheTokenIsIssued(): void
    {
        $token = $this->createToken();
        $token->extraClaims = ['name' => "\xFF"];

        $this->expectException(LogicException::class);
        $this->expectExceptionMessage('An extra claim cannot be encoded as JSON');

        $token->assertCanBeIssued();
    }

    public function testEmptyPrivateKeyIsNoticedBeforeTheTokenIsIssued(): void
    {
        $key = self::createStub(CryptKeyInterface::class);
        $key->method('getKeyContents')->willReturn('');
        $token = $this->createToken();
        $token->setPrivateKey($key);

        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('Private key is empty');

        $token->assertCanBeIssued();
    }

    public function testIssuedTokenIsAcceptedByTheResourceServer(): void
    {
        $repository = $this->createMock(AccessTokenRepositoryInterface::class);
        $repository->expects(self::once())->method('isAccessTokenRevoked')->with('token-id')->willReturn(false);

        $publicKey = 'file://' . __DIR__ . '/../../Stubs/public.key';
        $server = new ResourceServer(
            $repository,
            $publicKey,
            new JwtProfileTokenValidator($repository, $publicKey, self::ISSUER, self::RESOURCE)
        );

        $token = $this->createToken();
        $token->setUserIdentifier('user-id');
        $token->addScope($this->createScope('read'));
        $token->addScope($this->createScope('write'));

        $request = $server->validateAuthenticatedRequest(
            (new ServerRequest())->withHeader('authorization', 'Bearer ' . $token->toString())
        );

        self::assertSame([
            'oauth_access_token_id' => 'token-id',
            'oauth_client_id' => 'client-id',
            'oauth_user_id' => 'user-id',
            'oauth_scopes' => ['read', 'write'],
            'oauth_audience' => [self::RESOURCE],
        ], $request->getAttributes());
    }

    public function testDefaultFormatIsUnchanged(): void
    {
        $token = $this->configure(new AccessTokenEntity(), false);
        $token->addScope($this->createScope('read'));

        [$header, $claims] = $this->decode($token->toString());

        self::assertSame(['typ' => 'JWT', 'alg' => 'RS256'], $header);
        self::assertSame('client-id', $claims['aud']);
        self::assertSame(['read'], $claims['scopes']);

        $names = array_keys($claims);
        sort($names);
        self::assertSame(['aud', 'exp', 'iat', 'jti', 'nbf', 'scopes', 'sub'], $names);
    }

    private function createToken(): JwtProfileAccessTokenEntity
    {
        return $this->configure(new JwtProfileAccessTokenEntity());
    }

    /**
     * @template T of AccessTokenEntity|JwtProfileAccessTokenEntity
     *
     * @param T $token
     *
     * @return T
     */
    private function configure(AccessTokenEntity|JwtProfileAccessTokenEntity $token, bool $profile = true): AccessTokenEntity|JwtProfileAccessTokenEntity
    {
        $client = new ClientEntity();
        $client->setIdentifier('client-id');

        $token->setIdentifier('token-id');
        $token->setClient($client);
        $token->setExpiryDateTime((new DateTimeImmutable())->add(new DateInterval('PT1H')));
        $token->setPrivateKey(new CryptKey('file://' . __DIR__ . '/../../Stubs/private.key', null, false));

        if ($profile && $token instanceof JwtProfileAccessTokenEntity) {
            $token->setIssuer(self::ISSUER);
            $token->setDefaultAudience(self::RESOURCE);
        }

        return $token;
    }

    /**
     * @param non-empty-string $identifier
     */
    private function createScope(string $identifier): ScopeEntity
    {
        $scope = new ScopeEntity();
        $scope->setIdentifier($identifier);

        return $scope;
    }

    /**
     * @return array{array<mixed>, array<mixed>}
     */
    private function decode(string $jwt): array
    {
        [$header, $claims] = explode('.', $jwt);

        return [
            (array) json_decode((string) base64_decode(strtr($header, '-_', '+/'), true), true),
            (array) json_decode((string) base64_decode(strtr($claims, '-_', '+/'), true), true),
        ];
    }
}
