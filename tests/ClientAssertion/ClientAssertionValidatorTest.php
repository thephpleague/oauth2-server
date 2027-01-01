<?php

declare(strict_types=1);

namespace LeagueTests\ClientAssertion;

use DateTimeImmutable;
use InvalidArgumentException;
use League\OAuth2\Server\ClientAssertion\ClientAssertionValidator;
use League\OAuth2\Server\ClientAssertion\InvalidClientAssertionException;
use League\OAuth2\Server\Entities\ClientEntityInterface;
use LeagueTests\Stubs\ClientAssertionClientEntity;
use LeagueTests\Stubs\ClientAssertionRepository;
use LeagueTests\Stubs\ClientEntity;
use LeagueTests\Stubs\DPoPKey;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Clock\ClockInterface;
use stdClass;

use function array_fill;
use function array_filter;
use function array_keys;
use function array_merge;
use function array_replace;
use function explode;
use function hash_hmac;
use function json_encode;
use function openssl_error_string;
use function str_repeat;
use function strlen;
use function substr;

use const JSON_PRESERVE_ZERO_FRACTION;
use const JSON_THROW_ON_ERROR;

class ClientAssertionValidatorTest extends TestCase
{
    private const ISSUER = 'https://as.example';
    private const NOW = 1800000000;

    private static DPoPKey $key;
    private static DPoPKey $otherKey;
    private static DPoPKey $rsaKey;

    private ClientAssertionRepository $repository;

    public static function setUpBeforeClass(): void
    {
        self::$key = new DPoPKey('ES256');
        self::$otherKey = new DPoPKey('ES256');
        self::$rsaKey = new DPoPKey('RS256');
    }

    protected function setUp(): void
    {
        $this->repository = new ClientAssertionRepository();
    }

    public function testAcceptsAndClaimsAssertion(): void
    {
        $this->assertAccepted(self::createAssertion());

        $claimed = $this->repository->claimed;
        self::assertCount(1, $claimed);
        self::assertMatchesRegularExpression('/\A[A-Za-z0-9_-]{43}\z/', array_keys($claimed)[0]);
        self::assertSame(self::NOW + 60 + 60 + 60, $claimed[array_keys($claimed)[0]]->getTimestamp());
    }

    /**
     * @return array<string, array{array<string, mixed>, array<string, mixed>}>
     */
    public static function acceptedProvider(): array
    {
        return [
            'minimal'                       => [[], []],
            'no type'                       => [[], ['typ' => null]],
            'explicit type'                 => [[], ['typ' => 'client-authentication+jwt']],
            'media type, other case'        => [[], ['typ' => 'application/Client-Authentication+JWT']],
            'audience in an array'          => [['aud' => [self::ISSUER]], []],
            'issued and valid now'          => [['iat' => self::NOW, 'nbf' => self::NOW], []],
            'clock of the client is ahead'  => [['iat' => self::NOW + 60, 'nbf' => self::NOW + 60], []],
            'longest lifetime'              => [['exp' => self::NOW + 360], []],
            'expired within the leeway'     => [['exp' => self::NOW - 59], []],
            'fractions'                     => [['exp' => self::NOW + 1.5, 'iat' => self::NOW - 0.5], []],
            'other claims'                  => [['scope' => 'x', 'client_id' => 'somebody'], []],
            'unknown kid, key without one'  => [[], ['kid' => 'x']],
            // Headers that point to keys are not used
            'ignored headers'               => [[], ['jku' => 'https://evil.example', 'x5u' => 'https://evil.example', 'x5c' => ['a'], 'jwk' => []]],
        ];
    }

    /**
     * @param array<string, mixed> $claims
     * @param array<string, mixed> $header
     */
    #[DataProvider('acceptedProvider')]
    public function testAccepts(array $claims, array $header): void
    {
        $this->assertAccepted(self::createAssertion($claims, $header));
        self::assertCount(1, $this->repository->claimed);
    }

    /**
     * @return array<string, array{array<string, mixed>, array<string, mixed>, string}>
     */
    public static function rejectedProvider(): array
    {
        $audience = 'The only `aud` of the client assertion must be the issuer identifier of this authorization server';
        $type = 'The JWT is not a client assertion according to its `typ`';
        $algorithm = 'The algorithm of the client assertion is not accepted';
        $subject = 'The client assertion has no valid `sub`';
        $issuer = 'The `iss` and `sub` of the client assertion must be the client ID';
        $expiry = 'The client assertion has no valid `exp`';
        $early = 'The client assertion is not valid yet';
        $id = 'The client assertion has no valid `jti`';

        return [
            'no audience'                 => [['aud' => null], [], $audience],
            'token endpoint'              => [['aud' => self::ISSUER . '/token'], [], $audience],
            'issuer and token endpoint'   => [['aud' => [self::ISSUER, self::ISSUER . '/token']], [], $audience],
            'issuer and another server'   => [['aud' => [self::ISSUER, 'https://evil.example']], [], $audience],
            'issuer twice'                => [['aud' => [self::ISSUER, self::ISSUER]], [], $audience],
            'issuer with a slash'         => [['aud' => self::ISSUER . '/'], [], $audience],
            'issuer in other case'        => [['aud' => 'https://AS.example'], [], $audience],
            'empty audience'              => [['aud' => []], [], $audience],
            'nested audience'             => [['aud' => [[self::ISSUER]]], [], $audience],
            'audience as a key'           => [['aud' => [self::ISSUER => true]], [], $audience],
            'true as audience'            => [['aud' => true], [], $audience],
            'DPoP proof'                  => [[], ['typ' => 'dpop+jwt'], $type],
            'access token'                => [[], ['typ' => 'at+jwt'], $type],
            'request object'              => [[], ['typ' => 'oauth-authz-req+jwt'], $type],
            'array as type'               => [[], ['typ' => ['JWT']], $type],
            'empty type'                  => [[], ['typ' => ''], $type],
            'type with a line break'      => [[], ['typ' => "JWT\n"], $type],
            'no algorithm'                => [[], ['alg' => null], $algorithm],
            'none'                        => [[], ['alg' => 'none'], $algorithm],
            'HMAC'                        => [[], ['alg' => 'HS256'], $algorithm],
            'lower case algorithm'        => [[], ['alg' => 'es256'], $algorithm],
            'algorithm that is not on'    => [[], ['alg' => 'ES384'], $algorithm],
            'array as algorithm'          => [[], ['alg' => ['ES256']], $algorithm],
            'algorithm of another key'    => [[], ['alg' => 'RS256'], 'The signature of the client assertion is invalid'],
            'critical header'             => [[], ['crit' => ['b64'], 'b64' => false], 'The client assertion has unsupported critical headers'],
            'array as kid'                => [[], ['kid' => ['a']], 'The `kid` of the client assertion must be a string'],
            'number as kid'               => [[], ['kid' => 1], 'The `kid` of the client assertion must be a string'],
            'no subject'                  => [['sub' => null], [], $subject],
            'empty subject'               => [['sub' => '', 'iss' => ''], [], $subject],
            'array as subject'            => [['sub' => ['client'], 'iss' => ['client']], [], $subject],
            'control character'           => [['sub' => "client\0", 'iss' => "client\0"], [], $subject],
            'no issuer'                   => [['iss' => null], [], $issuer],
            'issuer is somebody else'     => [['iss' => 'other'], [], $issuer],
            'issuer in an array'          => [['iss' => ['client']], [], $issuer],
            'issuer is the server'        => [['iss' => self::ISSUER], [], $issuer],
            'no expiry'                   => [['exp' => null], [], $expiry],
            'string as expiry'            => [['exp' => (string) (self::NOW + 60)], [], $expiry],
            'array as expiry'             => [['exp' => [self::NOW + 60]], [], $expiry],
            'expired'                     => [['exp' => self::NOW - 60], [], 'The client assertion has expired'],
            'negative expiry'             => [['exp' => -1], [], 'The client assertion has expired'],
            'expires too late'            => [['exp' => self::NOW + 361], [], 'The client assertion is valid for too long'],
            'huge expiry'                 => [['exp' => 1.0e300], [], 'The client assertion is valid for too long'],
            'milliseconds'                => [['exp' => (self::NOW + 60) * 1000], [], 'The client assertion is valid for too long'],
            'not valid yet'               => [['nbf' => self::NOW + 61], [], $early],
            'string as nbf'               => [['nbf' => '1'], [], $early],
            'issued in the future'        => [['iat' => self::NOW + 61], [], $early],
            'array as iat'                => [['iat' => []], [], $early],
            'no identifier'               => [['jti' => null], [], $id],
            'empty identifier'            => [['jti' => ''], [], $id],
            'number as identifier'        => [['jti' => 1], [], $id],
            'array as identifier'         => [['jti' => ['a']], [], $id],
            'identifier of other client'  => [['sub' => 'other', 'iss' => 'other'], [], 'The client assertion was made for another client'],
            'client in other case'        => [['sub' => 'Client', 'iss' => 'Client'], [], 'The client assertion was made for another client'],
        ];
    }

    /**
     * @param array<string, mixed> $claims
     * @param array<string, mixed> $header
     */
    #[DataProvider('rejectedProvider')]
    public function testRejects(array $claims, array $header, string $expectedMessage): void
    {
        $this->assertRejected($expectedMessage, self::createAssertion($claims, $header));
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function malformedProvider(): iterable
    {
        $segment = static fn (string $data): string => DPoPKey::base64Url($data);
        $claims = $segment('{"iss":"client","sub":"client"}');
        $header = $segment('{"alg":"ES256"}');

        yield 'empty' => [''];
        yield 'no JWT' => ['client'];
        yield 'two segments' => ["$header.$claims"];
        yield 'empty signature' => ["$header.$claims."];
        yield 'encrypted JWT' => ["$header.a.b.c.$claims"];
        yield 'two JWTs' => ["$header.$claims.AAAA,$header.$claims.AAAA"];
        yield 'line break' => ["$header.$claims.AAAA\n"];
        yield 'JSON serialization' => ['{"payload":"' . $claims . '","protected":"' . $header . '","signature":"AAAA"}'];
        yield 'too long' => ["$header.$claims." . str_repeat('A', 8192)];
        yield 'header is not JSON' => [$segment('{') . ".$claims.AAAA"];
        yield 'header is a string' => [$segment('"ES256"') . ".$claims.AAAA"];
        yield 'header is null' => [$segment('null') . ".$claims.AAAA"];
        yield 'claims are not UTF-8' => ["$header." . $segment("{\"sub\":\"\xFF\"}") . '.AAAA'];
        yield 'claims are a number' => ["$header." . $segment('1') . '.AAAA'];
        yield 'deeply nested claims' => ["$header." . $segment(str_repeat('[', 600) . str_repeat(']', 600)) . '.AAAA'];
        yield 'header is not canonical base64url' => [substr($header, 0, -1) . "1.$claims.AAAA"];
    }

    #[DataProvider('malformedProvider')]
    public function testRejectsMalformedAssertion(string $jwt): void
    {
        $this->assertRejected(null, $jwt);
    }

    public function testLengthIsLimited(): void
    {
        $this->assertAccepted(self::createAssertion(['x' => str_repeat('a', 5500)]));
        $this->assertRejected(
            'The client assertion is not a signed JWT, or it is too long',
            self::createAssertion(['x' => str_repeat('a', 6000)])
        );
    }

    public function testDepthIsLimited(): void
    {
        $nested = [];

        for ($levels = 1; $levels < 14; ++$levels) {
            $nested = [$nested];
        }

        // The claims are the first of 16 levels, and the content of the innermost array is the last
        $this->assertAccepted(self::createAssertion(['x' => $nested]));
        $this->assertRejected('The client assertion is malformed', self::createAssertion(['x' => [$nested]]));
    }

    public function testRejectsManipulatedAssertion(): void
    {
        [$header, $claims, $signature] = explode('.', self::createAssertion());
        [, $otherClaims] = explode('.', self::createAssertion(['jti' => 'other']));
        [$otherHeader] = explode('.', self::createAssertion([], ['kid' => 'other']));

        $message = 'The signature of the client assertion is invalid';
        $this->assertRejected($message, "$header.$otherClaims.$signature");
        $this->assertRejected($message, "$otherHeader.$claims.$signature");
        $this->assertRejected($message, "$header.$claims.AAAA");
        // r = s = 0 (CVE-2022-21449)
        $this->assertRejected($message, "$header.$claims." . str_repeat('A', strlen($signature)));
        $this->assertRejected('The client assertion is malformed', "$header.$claims.A");
        self::assertFalse(openssl_error_string());

        $this->assertAccepted("$header.$claims.$signature");
    }

    public function testRejectsKeyInHeader(): void
    {
        $this->assertRejected(
            'The signature of the client assertion is invalid',
            self::createAssertion([], ['jwk' => self::$otherKey->jwk], self::$otherKey)
        );
    }

    /**
     * The classic confusion: the public key, which is no secret, as the key of an HMAC.
     */
    public function testRejectsHmacWithPublicKey(): void
    {
        $payload = DPoPKey::base64Url('{"alg":"HS256"}') . '.' . explode('.', self::createAssertion())[1];
        $jwt = $payload . '.' . DPoPKey::base64Url(
            hash_hmac('sha256', $payload, json_encode(self::$rsaKey->jwk, JSON_THROW_ON_ERROR), true)
        );

        $this->assertRejected(
            'The algorithm of the client assertion is not accepted',
            $jwt,
            new ClientAssertionClientEntity('client', [self::$rsaKey->jwk, ['kty' => 'oct', 'k' => 'AAAA']])
        );
    }

    public function testAssertionCanOnlyBeUsedOnce(): void
    {
        $jwt = self::createAssertion(['jti' => 'a']);

        $this->assertAccepted($jwt);
        $this->assertRejected('The client assertion has been used before', $jwt);
        // Another assertion with the same identifier
        $this->assertRejected(
            'The client assertion has been used before',
            self::createAssertion(['jti' => 'a', 'exp' => self::NOW + 100])
        );
        $this->assertAccepted(self::createAssertion(['jti' => 'A']));
    }

    public function testIdentifiersOfClientsAreSeparate(): void
    {
        $this->assertAccepted(self::createAssertion(['jti' => 'a']));
        $this->assertAccepted(
            self::createAssertion(['jti' => 'a', 'sub' => 'other', 'iss' => 'other']),
            new ClientAssertionClientEntity('other', [self::$key->jwk])
        );
        self::assertCount(2, $this->repository->claimed);
    }

    public function testIsClaimedUntilItIsNoLongerAccepted(): void
    {
        $jwt = self::createAssertion(['exp' => self::NOW + 10.2]);
        $this->assertAccepted($jwt);

        // A minute longer, for an assertion that expires before it is claimed, and for the clock of the storage
        foreach ($this->repository->claimed as $expiresAt) {
            self::assertSame(self::NOW + 71 + 60, $expiresAt->getTimestamp());
        }

        $repository = $this->repository;
        $this->repository = new ClientAssertionRepository();
        $this->assertAccepted($jwt, null, self::NOW + 70);

        $this->repository = $repository;
        $this->assertRejected('The client assertion has expired', $jwt, null, self::NOW + 71);
    }

    public function testClientMustBeRegisteredForAssertions(): void
    {
        $client = new ClientEntity();
        $client->setIdentifier('client');
        $message = 'The client is not registered for client assertions';

        $this->assertRejected($message, self::createAssertion(), $client);
        $this->assertRejected($message, self::createAssertion(), new ClientAssertionClientEntity('client', null));
    }

    /**
     * @return iterable<string, array{array<array-key, mixed>}>
     */
    public static function unusableKeysProvider(): iterable
    {
        $key = (new DPoPKey('ES256'))->jwk;

        yield 'no keys' => [[]];
        yield 'another key' => [[$key]];
        yield 'not a list of keys' => [['x', 1, null, [], new stdClass(), ['kty' => 'EC'], ['kty' => ['EC']]]];
        yield 'incomplete key' => [[array_merge($key, ['x' => null]), array_merge($key, ['y' => ['a']])]];
        yield 'point that is not on the curve' => [[array_merge($key, ['y' => $key['x']])]];
    }

    /**
     * @param array<array-key, mixed> $keys
     */
    #[DataProvider('unusableKeysProvider')]
    public function testRejectsWithoutUsableKey(array $keys): void
    {
        $this->assertRejected(
            'The signature of the client assertion is invalid',
            self::createAssertion(),
            new ClientAssertionClientEntity('client', $keys)
        );
        $this->assertAccepted(
            self::createAssertion(),
            new ClientAssertionClientEntity('client', [...$keys, self::$key->jwk])
        );
    }

    /**
     * @return array<string, array{array<string, mixed>, bool}>
     */
    public static function keyMembersProvider(): array
    {
        return [
            'algorithm'               => [['alg' => 'ES256'], true],
            'other algorithm'         => [['alg' => 'ES384'], false],
            'array as algorithm'      => [['alg' => ['ES256']], false],
            'for signatures'          => [['use' => 'sig', 'key_ops' => ['verify']], true],
            'for encryption'          => [['use' => 'enc'], false],
            'for other operations'    => [['key_ops' => ['encrypt', 'sign']], false],
            'object as operations'    => [['key_ops' => new stdClass()], false],
            'private key'             => [['d' => 'AAAA'], false],
            'same kid'                => [['kid' => 'a'], true],
            'other kid'               => [['kid' => 'b'], false],
            'array as kid'            => [['kid' => ['a']], false],
            'number as kid'           => [['kid' => 0], false],
        ];
    }

    /**
     * @param array<string, mixed> $members
     */
    #[DataProvider('keyMembersProvider')]
    public function testRespectsMembersOfKey(array $members, bool $isAccepted): void
    {
        $client = new ClientAssertionClientEntity('client', [array_merge(self::$key->jwk, $members)]);
        $jwt = self::createAssertion([], ['kid' => 'a']);

        if ($isAccepted) {
            $this->assertAccepted($jwt, $client);
        } else {
            $this->assertRejected('The signature of the client assertion is invalid', $jwt, $client);
        }
    }

    public function testKeyRotation(): void
    {
        $old = array_merge(self::$key->jwk, ['kid' => 'old']);
        $new = array_merge(self::$otherKey->jwk, ['kid' => 'new']);
        $client = new ClientAssertionClientEntity('client', [$old, $new]);

        $this->assertAccepted(self::createAssertion([], ['kid' => 'old']), $client);
        $this->assertAccepted(self::createAssertion([], ['kid' => 'new'], self::$otherKey), $client);
        // Without `kid` both are tried
        $this->assertAccepted(self::createAssertion([], [], self::$otherKey), $client);
        $this->assertRejected(
            'The signature of the client assertion is invalid',
            self::createAssertion([], ['kid' => 'old'], self::$otherKey),
            $client
        );
        $this->assertRejected(
            'The signature of the client assertion is invalid',
            self::createAssertion([], ['kid' => 'old']),
            new ClientAssertionClientEntity('client', [$new])
        );
    }

    public function testNumberOfCheckedSignaturesIsLimited(): void
    {
        $message = 'The client assertion needs a `kid` that identifies the key';
        $others = array_fill(0, 5, self::$otherKey->jwk);

        $this->assertAccepted(
            self::createAssertion(),
            new ClientAssertionClientEntity('client', [...array_fill(0, 4, self::$otherKey->jwk), self::$key->jwk])
        );
        $this->assertRejected($message, self::createAssertion(), new ClientAssertionClientEntity('client', [self::$key->jwk, ...$others]));
        $this->assertRejected(
            $message,
            self::createAssertion([], ['kid' => 'a']),
            new ClientAssertionClientEntity('client', array_fill(0, 6, array_merge(self::$key->jwk, ['kid' => 'a'])))
        );

        // Keys that are no candidates do not count
        $this->assertAccepted(
            self::createAssertion(),
            new ClientAssertionClientEntity('client', [...array_fill(0, 6, self::$rsaKey->jwk), self::$key->jwk])
        );
        $this->assertAccepted(
            self::createAssertion([], ['kid' => 'a']),
            new ClientAssertionClientEntity('client', [...$others, self::$rsaKey->jwk, array_merge(self::$key->jwk, ['kid' => 'a'])])
        );
    }

    /**
     * @return array<string, array{string}>
     */
    public static function algorithmProvider(): array
    {
        return [
            'ES256' => ['ES256'], 'ES384' => ['ES384'], 'ES512' => ['ES512'],
            'RS256' => ['RS256'], 'RS384' => ['RS384'], 'RS512' => ['RS512'],
        ];
    }

    #[DataProvider('algorithmProvider')]
    public function testAlgorithms(string $algorithm): void
    {
        $key = new DPoPKey($algorithm);
        $client = new ClientAssertionClientEntity('client', [$key->jwk]);
        $jwt = self::createAssertion([], ['alg' => $algorithm], $key);
        $validator = new ClientAssertionValidator(self::ISSUER, $this->repository, [$algorithm], clock: self::createClock(self::NOW));

        $validator->authenticate($validator->parse($jwt), $client);
        self::assertCount(1, $this->repository->claimed);

        $validator = new ClientAssertionValidator(
            self::ISSUER,
            $this->repository,
            [$algorithm === 'ES256' ? 'RS256' : 'ES256'],
            clock: self::createClock(self::NOW)
        );
        $this->expectExceptionObject(new InvalidClientAssertionException('The algorithm of the client assertion is not accepted'));
        $validator->parse($jwt);
    }

    public function testSystemClockIsTheDefault(): void
    {
        $validator = new ClientAssertionValidator(self::ISSUER, $this->repository);
        $now = (new DateTimeImmutable())->getTimestamp();

        self::assertSame('client', $validator->parse(self::createAssertion(['exp' => $now + 60]))->clientId);
        $this->expectException(InvalidClientAssertionException::class);
        $validator->parse(self::createAssertion(['exp' => $now - 60]));
    }

    public function testConfiguration(): void
    {
        $validator = new ClientAssertionValidator(self::ISSUER . '/tenant', $this->repository, ['ES256', 'RS512', 'ES256']);

        self::assertSame(self::ISSUER . '/tenant', $validator->getIssuer());
        self::assertSame(['ES256', 'RS512'], $validator->getAlgorithms());
    }

    /**
     * @return array<string, array{string, list<string>, int, int}>
     */
    public static function invalidConfigurationProvider(): array
    {
        return [
            'empty issuer'        => ['', ['ES256'], 300, 60],
            'issuer is no URL'    => ['as.example', ['ES256'], 300, 60],
            'issuer with query'   => ['https://as.example?a', ['ES256'], 300, 60],
            'issuer with fragment' => ['https://as.example#a', ['ES256'], 300, 60],
            'line break'          => ["https://as.example\n", ['ES256'], 300, 60],
            'no algorithms'       => [self::ISSUER, [], 300, 60],
            'symmetric algorithm' => [self::ISSUER, ['ES256', 'HS256'], 300, 60],
            'none'                => [self::ISSUER, ['none'], 300, 60],
            'no lifetime'         => [self::ISSUER, ['ES256'], 0, 60],
            'negative leeway'     => [self::ISSUER, ['ES256'], 300, -1],
        ];
    }

    /**
     * @param list<string> $algorithms
     */
    #[DataProvider('invalidConfigurationProvider')]
    public function testInvalidConfiguration(string $issuer, array $algorithms, int $maxLifetime, int $leeway): void
    {
        $this->expectException(InvalidArgumentException::class);
        new ClientAssertionValidator($issuer, $this->repository, $algorithms, $maxLifetime, $leeway);
    }

    private function assertAccepted(string $jwt, ?ClientEntityInterface $client = null, int $now = self::NOW): void
    {
        $claimed = $this->repository->claimed;
        $this->authenticate($jwt, $client, $now);

        self::assertCount(1, array_filter(
            array_keys($this->repository->claimed),
            static fn (string $id): bool => !isset($claimed[$id])
        ));
    }

    private function assertRejected(
        ?string $expectedMessage,
        string $jwt,
        ?ClientEntityInterface $client = null,
        int $now = self::NOW
    ): void {
        $claimed = $this->repository->claimed;

        try {
            $this->authenticate($jwt, $client, $now);
        } catch (InvalidClientAssertionException $exception) {
            self::assertSame($expectedMessage ?? $exception->getMessage(), $exception->getMessage());
            self::assertSame($claimed, $this->repository->claimed, 'A rejected assertion must not be stored');

            return;
        }

        self::fail('The assertion was accepted');
    }

    private function authenticate(string $jwt, ?ClientEntityInterface $client, int $now): void
    {
        $validator = new ClientAssertionValidator(self::ISSUER, $this->repository, clock: self::createClock($now));

        $validator->authenticate(
            $validator->parse($jwt),
            $client ?? new ClientAssertionClientEntity('client', [self::$key->jwk])
        );
    }

    /**
     * @param array<string, mixed> $claims Replace the default claims. Null removes one
     * @param array<string, mixed> $header Replace the default header. Null removes a member
     */
    private static function createAssertion(array $claims = [], array $header = [], ?DPoPKey $key = null): string
    {
        static $id = 0;

        $isSet = static fn (mixed $value): bool => $value !== null;
        $header = array_filter(array_replace(['typ' => 'JWT', 'alg' => 'ES256'], $header), $isSet);
        $claims = array_filter(array_replace([
            'iss' => 'client',
            'sub' => 'client',
            'aud' => self::ISSUER,
            'exp' => self::NOW + 60,
            'jti' => 'id-' . ++$id,
        ], $claims), $isSet);

        return ($key ?? self::$key)->createRawProof(
            json_encode($header, JSON_THROW_ON_ERROR),
            json_encode($claims, JSON_THROW_ON_ERROR | JSON_PRESERVE_ZERO_FRACTION)
        );
    }

    private static function createClock(int $now): ClockInterface
    {
        return new class ($now) implements ClockInterface {
            public function __construct(private int $now)
            {
            }

            public function now(): DateTimeImmutable
            {
                return (new DateTimeImmutable())->setTimestamp($this->now);
            }
        };
    }
}
