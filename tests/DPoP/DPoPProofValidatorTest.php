<?php

declare(strict_types=1);

namespace LeagueTests\DPoP;

use DateTimeImmutable;
use InvalidArgumentException;
use Laminas\Diactoros\ServerRequest;
use League\OAuth2\Server\DPoP\DPoPChallenge;
use League\OAuth2\Server\DPoP\DPoPProofValidator;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\Repositories\DPoPNonceRepositoryInterface;
use League\OAuth2\Server\Repositories\DPoPProofRepositoryInterface;
use LeagueTests\Stubs\DPoPKey;
use LeagueTests\Stubs\FixedClock;
use LeagueTests\Stubs\FixedDPoPNonceRepository;
use LeagueTests\Stubs\InMemoryDPoPProofRepository;
use LogicException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use RuntimeException;

use function array_keys;
use function array_values;
use function chr;
use function explode;
use function hash;
use function implode;
use function json_encode;
use function mt_rand;
use function mt_srand;
use function openssl_pkey_get_details;
use function openssl_pkey_get_public;
use function ord;
use function str_repeat;
use function strlen;
use function strtoupper;
use function substr;

use const JSON_THROW_ON_ERROR;

class DPoPProofValidatorTest extends TestCase
{
    private const URI = 'https://server.example.com/token';
    private const NOW = 1562262616;

    /**
     * The proof of RFC 9449, figure 2
     */
    private const RFC_TOKEN_PROOF = 'eyJ0eXAiOiJkcG9wK2p3dCIsImFsZyI6IkVTMjU2IiwiandrIjp7Imt0eSI6Ik'
        . 'VDIiwieCI6Imw4dEZyaHgtMzR0VjNoUklDUkRZOXpDa0RscEJoRjQyVVFVZldWQVdCR'
        . 'nMiLCJ5IjoiOVZFNGpmX09rX282NHpiVFRsY3VOSmFqSG10NnY5VERWclUwQ2R2R1JE'
        . 'QSIsImNydiI6IlAtMjU2In19.eyJqdGkiOiItQndDM0VTYzZhY2MybFRjIiwiaHRtIj'
        . 'oiUE9TVCIsImh0dSI6Imh0dHBzOi8vc2VydmVyLmV4YW1wbGUuY29tL3Rva2VuIiwia'
        . 'WF0IjoxNTYyMjYyNjE2fQ.2-GxA6T8lP4vfrg8v-FdWP0A0zdrj8igiMLvqRMUvwnQg'
        . '4PtFLbdLXiOSsX0x7NVY-FNyJK70nfbV37xRZT3Lg';

    /**
     * The proof of RFC 9449, figure 13
     */
    private const RFC_RESOURCE_PROOF = 'eyJ0eXAiOiJkcG9wK2p3dCIsImFsZyI6IkVTMjU2IiwiandrIjp7Imt0eSI6Ik'
        . 'VDIiwieCI6Imw4dEZyaHgtMzR0VjNoUklDUkRZOXpDa0RscEJoRjQyVVFVZldWQVdCR'
        . 'nMiLCJ5IjoiOVZFNGpmX09rX282NHpiVFRsY3VOSmFqSG10NnY5VERWclUwQ2R2R1JE'
        . 'QSIsImNydiI6IlAtMjU2In19.eyJqdGkiOiJlMWozVl9iS2ljOC1MQUVCIiwiaHRtIj'
        . 'oiR0VUIiwiaHR1IjoiaHR0cHM6Ly9yZXNvdXJjZS5leGFtcGxlLm9yZy9wcm90ZWN0Z'
        . 'WRyZXNvdXJjZSIsImlhdCI6MTU2MjI2MjYxOCwiYXRoIjoiZlVIeU8ycjJaM0RaNTNF'
        . 'c05yV0JiMHhXWG9hTnk1OUlpS0NBcWtzbVFFbyJ9.2oW9RP35yRqzhrtNP86L-Ey71E'
        . 'OptxRimPPToA1plemAgR6pxHF8y6-yqyVnmcw6Fy1dqd-jfxSYoMxhAJpLjA';

    private static ?DPoPKey $key = null;

    private InMemoryDPoPProofRepository $proofRepository;

    protected function setUp(): void
    {
        $this->proofRepository = new InMemoryDPoPProofRepository();
    }

    private static function key(): DPoPKey
    {
        return self::$key ??= new DPoPKey();
    }

    /**
     * @param list<string> $algorithms
     */
    private function createValidator(
        ?string $publicBaseUri = null,
        array $algorithms = ['ES256'],
        ?DPoPNonceRepositoryInterface $nonceRepository = null,
        int $now = self::NOW
    ): DPoPProofValidator {
        return new DPoPProofValidator(
            $this->proofRepository,
            $publicBaseUri,
            $algorithms,
            $nonceRepository,
            clock: new FixedClock($now)
        );
    }

    /**
     * @param string|string[] $proof
     */
    private static function createRequest(string|array $proof, string $uri = self::URI, string $method = 'POST'): ServerRequest
    {
        return new ServerRequest([], [], $uri, $method, headers: $proof === [] ? [] : ['dpop' => $proof]);
    }

    /**
     * @param array<string, mixed> $claims
     * @param array<string, mixed> $header
     */
    private static function createProof(array $claims = [], array $header = []): string
    {
        return self::key()->createProof('POST', self::URI, [...['iat' => self::NOW], ...$claims], $header);
    }

    private function assertRejected(DPoPProofValidator $validator, ServerRequest $request, string $hint, ?string $accessToken = null): void
    {
        try {
            $validator->validate($request, $accessToken);
            self::fail('The proof was accepted');
        } catch (OAuthServerException $exception) {
            self::assertSame('invalid_dpop_proof', $exception->getErrorType());
            self::assertSame(20, $exception->getCode());
            self::assertSame(400, $exception->getHttpStatusCode());
            self::assertArrayNotHasKey('WWW-Authenticate', $exception->getHttpHeaders());
            self::assertStringContainsString($hint, (string) $exception->getHint());
        }

        self::assertSame([], $this->proofRepository->proofs, 'A rejected proof must not be stored');
    }

    public function testExamplesOfTheSpecification(): void
    {
        $proof = $this->createValidator()->validate(self::createRequest(self::RFC_TOKEN_PROOF));

        self::assertSame('0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I', $proof->keyThumbprint);
        self::assertNull($proof->nonce);

        $proof = $this->createValidator()->validate(
            self::createRequest(self::RFC_RESOURCE_PROOF, 'https://resource.example.org/protectedresource', 'GET'),
            'Kz~8mXK1EalYznwH-LC-1fBAo.4Ljp~zsPE_NeO.gxU'
        );

        self::assertSame('0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I', $proof->keyThumbprint);
        self::assertCount(2, $this->proofRepository->proofs);
    }

    public function testEveryAlgorithm(): void
    {
        $algorithms = ['ES256', 'ES384', 'ES512', 'RS256', 'RS384', 'RS512'];
        $validator = $this->createValidator(algorithms: $algorithms);

        self::assertSame($algorithms, $validator->getAlgorithms());

        foreach ($algorithms as $algorithm) {
            $key = new DPoPKey($algorithm);
            $proof = $key->createProof('POST', self::URI, ['iat' => self::NOW]);

            self::assertSame(
                $key->getThumbprint(),
                $validator->validate(self::createRequest($proof))->keyThumbprint
            );
        }
    }

    public function testProofCanOnlyBeUsedOnce(): void
    {
        $request = self::createRequest(self::createProof(['jti' => str_repeat('long', 1000)]));
        $proof = $this->createValidator()->validate($request);

        self::assertSame([$proof->id], array_keys($this->proofRepository->proofs));
        self::assertSame(43, strlen($proof->id));

        $this->expectException(OAuthServerException::class);
        $this->expectExceptionCode(20);
        $this->createValidator()->validate($request);
    }

    public function testIdentifiersOfDifferentKeysDoNotCollide(): void
    {
        $validator = $this->createValidator();
        $validator->validate(self::createRequest(self::createProof(['jti' => 'same'])));
        $validator->validate(self::createRequest(
            (new DPoPKey())->createProof('POST', self::URI, ['jti' => 'same', 'iat' => self::NOW])
        ));

        self::assertCount(2, $this->proofRepository->proofs);
    }

    public function testCheckDoesNotUseUpTheProof(): void
    {
        $validator = $this->createValidator();
        $request = self::createRequest(self::createProof());
        $proof = $validator->check($request);

        self::assertSame([], $this->proofRepository->proofs);

        $validator->claim($proof);

        $this->expectException(OAuthServerException::class);
        $validator->claim($validator->check($request));
    }

    public function testFailureOfTheStorageIsNotHidden(): void
    {
        $repository = new class () implements DPoPProofRepositoryInterface {
            public function claimProof(string $proofId, DateTimeImmutable $expiresAt): bool
            {
                throw new RuntimeException('Storage is down');
            }
        };

        $this->expectExceptionObject(new RuntimeException('Storage is down'));
        (new DPoPProofValidator($repository, null, clock: new FixedClock(self::NOW)))
            ->validate(self::createRequest(self::createProof()));
    }

    public function testProofIsRememberedForAsLongAsItIsAccepted(): void
    {
        foreach ([self::NOW, self::NOW + 60, self::NOW - 300, self::NOW + 0.5] as $issuedAt) {
            $request = self::createRequest(self::createProof(['iat' => $issuedAt]));
            $expiresAt = $this->createValidator()->validate($request)->expiresAt->getTimestamp();

            // A minute for a proof that expires between check() and claim(), and for the clock of the storage
            self::assertGreaterThanOrEqual($issuedAt + 300 + 60, $expiresAt);

            try {
                $this->createValidator(now: $expiresAt - 60)->check($request);
                self::fail('The proof was accepted after it has been forgotten');
            } catch (OAuthServerException $exception) {
                self::assertSame('The DPoP proof is too old', $exception->getHint());
            }
        }
    }

    /**
     * @return iterable<string, array{string|string[], string}>
     */
    public static function invalidProofProvider(): iterable
    {
        $proof = self::createProof();
        [$header, $claims, $signature] = explode('.', $proof);
        $publicPem = self::getPublicPem();

        yield 'no header' => [[], 'exactly one'];
        yield 'two headers' => [[$proof, self::createProof()], 'exactly one'];
        yield 'the same header twice' => [[$proof, $proof], 'exactly one'];
        yield 'two proofs in a header' => [$proof . ', ' . $proof, 'not a signed JWT'];
        yield 'empty header' => ['', 'not a signed JWT'];
        yield 'not a JWT' => ['proof', 'not a signed JWT'];
        yield 'two parts' => [$header . '.' . $claims, 'not a signed JWT'];
        yield 'empty signature' => [$header . '.' . $claims . '.', 'not a signed JWT'];
        yield 'four parts' => [$proof . '.a', 'not a signed JWT'];
        yield 'padding' => [$proof . '=', 'not a signed JWT'];
        yield 'too long' => [self::createProof(['extra' => str_repeat('a', 8192)]), 'too long'];
        yield 'invalid length of base64url' => [$header . 'a.' . $claims . '.' . $signature, 'malformed'];
        yield 'claims with an invalid length of base64url' => [$header . '.a.' . $signature, 'malformed'];

        foreach (['null', '1', '"a"', '{', '', "\xFF", '{"typ":"dpop+jwt"', str_repeat('[', 20) . str_repeat(']', 20)] as $i => $json) {
            yield 'malformed JSON header ' . $i => [self::key()->createRawProof($json . '', '{}'), ''];
        }

        foreach (['null', '1', '{', str_repeat('[', 20) . str_repeat(']', 20)] as $i => $json) {
            yield 'malformed JSON claims ' . $i => [
                self::key()->createRawProof(self::decode($header), $json),
                'malformed',
            ];
        }

        yield 'claims are a list' => [self::key()->createRawProof(self::decode($header), '[]'), 'HTTP method'];

        foreach ([null, 'JWT', 'at+jwt', 'dpop+jwt ', ['dpop+jwt'], 1, true] as $i => $type) {
            yield 'typ ' . $i => [self::createProof(header: ['typ' => $type]), 'type dpop+jwt'];
        }

        foreach ([null, 'none', 'None', '', 'HS256', 'es256', 'RS256', 'ES384', 'EdDSA', ['ES256'], 1, true] as $i => $algorithm) {
            yield 'alg ' . $i => [self::createProof(header: ['alg' => $algorithm]), 'algorithm'];
        }

        yield 'critical header' => [self::createProof(header: ['crit' => ['b64'], 'b64' => false]), 'critical'];
        yield 'none without signature' => [
            DPoPKey::base64Url('{"typ":"dpop+jwt","alg":"none"}') . '.' . $claims . '.AA',
            'algorithm',
        ];

        $hmacInput = DPoPKey::base64Url(json_encode(
            ['typ' => 'dpop+jwt', 'alg' => 'HS256', 'jwk' => self::key()->jwk],
            JSON_THROW_ON_ERROR
        )) . '.' . $claims;
        yield 'public key used as HMAC secret' => [
            $hmacInput . '.' . DPoPKey::base64Url(hash_hmac('sha256', $hmacInput, $publicPem, true)),
            'algorithm',
        ];

        foreach ([null, 'key', [], ['kty' => 'EC'], 1] as $i => $jwk) {
            yield 'jwk ' . $i => [self::createProof(header: ['jwk' => $jwk]), 'key'];
        }

        yield 'private key' => [self::createProof(header: ['jwk' => [...self::key()->jwk, 'd' => 'AQAB']]), 'private'];
        yield 'key of someone else' => [self::createProof(header: ['jwk' => (new DPoPKey())->jwk]), 'signature'];
        yield 'changed claims' => [
            $header . '.' . DPoPKey::base64Url(self::decode($claims) . ' ') . '.' . $signature,
            'signature',
        ];
        yield 'signature of another proof' => [
            $header . '.' . $claims . '.' . explode('.', self::createProof())[2],
            'signature',
        ];
        yield 'signature with the wrong length' => [$header . '.' . $claims . '.AAAA', 'signature'];
        yield 'signature in ASN.1' => [
            $header . '.' . $claims . '.' . DPoPKey::base64Url("\x30\x06\x02\x01\x01\x02\x01\x01"),
            'signature',
        ];

        foreach ([null, 'GET', 'post', '', ['POST'], true, 1] as $i => $method) {
            yield 'htm ' . $i => [self::createProof(['htm' => $method]), 'HTTP method'];
        }

        foreach ([null, '', 1, true, [self::URI]] as $i => $uri) {
            yield 'htu ' . $i => [self::createProof(['htu' => $uri]), 'URI'];
        }

        foreach ([null, '1562262616', [self::NOW], true, '', 'now'] as $i => $issuedAt) {
            yield 'iat ' . $i => [self::createProof(['iat' => $issuedAt]), '`iat`'];
        }

        yield 'too old' => [self::createProof(['iat' => self::NOW - 301]), 'too old'];
        yield 'negative iat' => [self::createProof(['iat' => -1]), 'too old'];
        yield 'from the future' => [self::createProof(['iat' => self::NOW + 61]), 'future'];
        yield 'milliseconds' => [self::createProof(['iat' => self::NOW * 1000]), 'future'];
        yield 'huge iat' => [self::createProof(['iat' => 1e300]), 'future'];
        yield 'infinite iat' => [
            self::key()->createRawProof(
                self::decode($header),
                '{"jti":"a","htm":"POST","htu":"' . self::URI . '","iat":1e999}'
            ),
            'future',
        ];

        foreach ([null, '', 1, ['a'], true] as $i => $id) {
            yield 'jti ' . $i => [self::createProof(['jti' => $id]), '`jti`'];
        }
    }

    /**
     * @param string|string[] $proof
     */
    #[DataProvider('invalidProofProvider')]
    public function testRejectsInvalidProofs(string|array $proof, string $hint): void
    {
        $this->assertRejected($this->createValidator(), self::createRequest($proof), $hint);
    }

    public function testAcceptsTheLimitsOfTheAge(): void
    {
        foreach ([self::NOW - 300, self::NOW + 60, self::NOW + 0.25] as $issuedAt) {
            $this->createValidator()->validate(self::createRequest(self::createProof(['iat' => $issuedAt])));
        }

        self::assertCount(3, $this->proofRepository->proofs);
    }

    public function testTypeIsCaseInsensitive(): void
    {
        foreach (['DPoP+JWT', 'application/dpop+jwt'] as $type) {
            $this->createValidator()->validate(self::createRequest(self::createProof(header: ['typ' => $type])));
        }

        self::assertCount(2, $this->proofRepository->proofs);
    }

    /**
     * @return iterable<string, array{string, string, 2?: bool}>
     */
    public static function uriProvider(): iterable
    {
        $accepted = [
            ['https://server.example.com/token', 'https://server.example.com/token?a=b#c'],
            ['https://server.example.com/token?a=b#c', 'https://server.example.com/token'],
            ['HTTPS://Server.Example.COM:443/token', 'https://server.example.com/token'],
            ['https://server.example.com:/token', 'https://server.example.com/token'],
            ['https://server.example.com', 'https://server.example.com/'],
            ['https://server.example.com/a/../%74oken', 'https://server.example.com/token'],
            ['https://server.example.com/%c3%bc', 'https://server.example.com/%C3%BC'],
            ['http://server.example.com:80/token', 'http://server.example.com/token'],
            ['https://server.example.com:8443/token', 'https://server.example.com:8443/token'],
            ['https://[::1]:8443/token', 'https://[::1]:8443/token'],
            ['https://XN--bcher-KVA.example:443/a/../token', 'https://xn--bcher-kva.example/token'],
        ];
        $rejected = [
            ['http://server.example.com/token', 'https://server.example.com/token'],
            ['https://server.example.com:8443/token', 'https://server.example.com/token'],
            ['https://server.example.com/token/', 'https://server.example.com/token'],
            ['https://server.example.com/Token', 'https://server.example.com/token'],
            ['https://server.example.com/', 'https://server.example.com/token'],
            ['https://attacker.example/token', 'https://server.example.com/token'],
            ['https://server.example.com.attacker.example/token', 'https://server.example.com/token'],
            ['https://server.example.com@attacker.example/token', 'https://server.example.com/token'],
            ['https://user@server.example.com/token', 'https://server.example.com/token'],
            ['https://server.example.com/a%2Fb', 'https://server.example.com/a/b'],
            ['https://server.example.com\\token', 'https://server.example.com/token'],
            ['https://server.example.com/token ', 'https://server.example.com/token'],
            ["https://server.example.com/token\n", 'https://server.example.com/token'],
            ['https://server.example.com/%zz', 'https://server.example.com/token'],
            ['https://server.example.com:99999/token', 'https://server.example.com/token'],
            ['https://xn--/token', 'https://server.example.com/token'],
            ['https://xn--bcher-kva.example/token', 'https://xn--bchr-kva.example/token'],
            ['https://host/token', 'https://xn--bcher-kva.example/token'],
            ['https://[::zz]/token', 'https://server.example.com/token'],
            ['//server.example.com/token', 'https://server.example.com/token'],
            ['/token', 'https://server.example.com/token'],
            ['token', 'https://server.example.com/token'],
            ['https:/token', 'https://server.example.com/token'],
            ['https://', 'https://server.example.com/token'],
            ['https://' . str_repeat('a', 4000) . '/token', 'https://server.example.com/token'],
            ['urn:example:token', 'https://server.example.com/token'],
            ["https://server.example.com/token\0", 'https://server.example.com/token'],
        ];

        foreach ($accepted as $i => [$claim, $uri]) {
            yield 'accepted ' . $i => [$claim, $uri, true];
        }

        foreach ($rejected as $i => [$claim, $uri]) {
            yield 'rejected ' . $i => [$claim, $uri, false];
        }
    }

    #[DataProvider('uriProvider')]
    public function testComparesNormalizedUris(string $claim, string $uri, bool $accepted): void
    {
        $request = self::createRequest(self::createProof(['htu' => $claim]), $uri);

        if (!$accepted) {
            $this->assertRejected($this->createValidator(), $request, 'another URI');

            return;
        }

        $this->createValidator()->validate($request);
        self::assertCount(1, $this->proofRepository->proofs);
    }

    public function testPublicBaseUri(): void
    {
        foreach (
            [
                ['https://server.example.com', 'http://10.0.0.1:8080/token'],
                ['https://server.example.com/', 'http://10.0.0.1:8080/token?a=b'],
                ['https://server.example.com/token', 'http://10.0.0.1:8080'],
                ['HTTPS://SERVER.example.com:443', 'http://localhost/token'],
            ] as [$baseUri, $uri]
        ) {
            $this->createValidator($baseUri)->validate(self::createRequest(self::createProof(), $uri));
        }

        $this->createValidator('https://server.example.com/v1')->validate(
            self::createRequest(self::createProof(['htu' => 'https://server.example.com/v1/token']), 'http://app/token')
        );

        self::assertCount(5, $this->proofRepository->proofs);
    }

    public function testPublicBaseUriDoesNotDependOnTheHostOfTheRequest(): void
    {
        // Captured by a malicious server, which replays it with its own name in the Host header
        $request = self::createRequest(
            self::createProof(['htu' => 'https://attacker.example/token']),
            'https://attacker.example/token'
        );

        $this->assertRejected($this->createValidator('https://server.example.com'), $request, 'another URI');
    }

    public function testUserInfoOfTheRequestIsIgnored(): void
    {
        $this->createValidator()->validate(
            self::createRequest(self::createProof(), 'https://user:password@server.example.com/token')
        );

        self::assertCount(1, $this->proofRepository->proofs);
    }

    public function testInternationalizedPublicBaseUri(): void
    {
        $this->createValidator('https://xn--bcher-kva.example')->validate(
            self::createRequest(self::createProof(['htu' => 'https://xn--bcher-kva.example/token']))
        );

        self::assertCount(1, $this->proofRepository->proofs);
    }

    public function testRequestWithoutUsableUri(): void
    {
        foreach (['', '/token'] as $uri) {
            $this->assertRejected($this->createValidator(), self::createRequest(self::createProof(), $uri), 'another URI');
        }
    }

    public function testAccessTokenHash(): void
    {
        $hash = DPoPKey::base64Url(hash('sha256', 'token', true));
        $validator = $this->createValidator();

        foreach ([null, '', 1, [$hash], $hash . '=', strtoupper($hash), hash('sha256', 'token')] as $value) {
            $this->assertRejected(
                $validator,
                self::createRequest(self::createProof(['ath' => $value])),
                'not made for the access token',
                'token'
            );
        }

        $this->assertRejected(
            $validator,
            self::createRequest(self::createProof(['ath' => $hash])),
            'not made for the access token',
            'another token'
        );

        $validator->validate(self::createRequest(self::createProof(['ath' => $hash])), 'token');
        self::assertCount(1, $this->proofRepository->proofs);
    }

    public function testNonce(): void
    {
        $nonceRepository = new FixedDPoPNonceRepository();
        $validator = $this->createValidator(nonceRepository: $nonceRepository);

        foreach ([null, '', 'nonce-0', 1, ['nonce-1'], "nonce-1\n", 'nonce 1', "\u{e9}"] as $nonce) {
            try {
                $validator->validate(self::createRequest(self::createProof(['nonce' => $nonce])));
                self::fail('The nonce was accepted');
            } catch (OAuthServerException $exception) {
                self::assertSame('use_dpop_nonce', $exception->getErrorType());
                self::assertSame(21, $exception->getCode());
                self::assertSame(400, $exception->getHttpStatusCode());
                self::assertSame('nonce-2', $exception->getHttpHeaders()['DPoP-Nonce']);
                self::assertSame('no-store', $exception->getHttpHeaders()['Cache-Control']);
            }
        }

        // The repository never sees a value that is not a nonce
        self::assertSame(['nonce-0'], $nonceRepository->checked);
        self::assertSame([], $this->proofRepository->proofs);

        foreach (['nonce-1', 'nonce-2'] as $nonce) {
            self::assertSame(
                $nonce,
                $validator->validate(self::createRequest(self::createProof(['nonce' => $nonce])))->nonce
            );
        }
    }

    public function testNonceIsIgnoredWithoutRepository(): void
    {
        $validator = $this->createValidator();

        self::assertNull($validator->getNonce());
        self::assertNull($validator->validate(self::createRequest(self::createProof(['nonce' => ['a']])))->nonce);
    }

    public function testNonceCannotInjectHeaders(): void
    {
        $validator = $this->createValidator(nonceRepository: new FixedDPoPNonceRepository("a\r\nSet-Cookie: a=b"));

        $this->expectException(LogicException::class);
        $validator->validate(self::createRequest(self::createProof()));
    }

    public function testErrorsOfAResourceServer(): void
    {
        $challenge = (new DPoPChallenge('api'))->withAlgorithms(['ES256']);
        $validator = $this->createValidator(nonceRepository: new FixedDPoPNonceRepository());

        try {
            $validator->validate(self::createRequest('a'), null, $challenge);
            self::fail('The proof was accepted');
        } catch (OAuthServerException $exception) {
            self::assertSame(401, $exception->getHttpStatusCode());
            self::assertSame(
                'DPoP realm="api", error="invalid_dpop_proof", '
                . 'error_description="The DPoP proof is missing or invalid.", algs="ES256"',
                $exception->getHttpHeaders()['WWW-Authenticate']
            );
        }

        try {
            $validator->validate(self::createRequest(self::createProof()), null, $challenge);
            self::fail('The proof was accepted');
        } catch (OAuthServerException $exception) {
            self::assertSame(401, $exception->getHttpStatusCode());
            self::assertSame('nonce-2', $exception->getHttpHeaders()['DPoP-Nonce']);
            self::assertSame(
                'DPoP realm="api", error="use_dpop_nonce", '
                . 'error_description="The DPoP proof must contain the nonce supplied by the server.", algs="ES256"',
                $exception->getHttpHeaders()['WWW-Authenticate']
            );
        }
    }

    /**
     * @return iterable<string, array{array<string, mixed>}>
     */
    public static function invalidConfigurationProvider(): iterable
    {
        yield 'relative URI' => [['publicBaseUri' => '/api']];
        yield 'empty URI' => [['publicBaseUri' => '']];
        yield 'URI with query' => [['publicBaseUri' => 'https://example.com?a']];
        yield 'URI with fragment' => [['publicBaseUri' => 'https://example.com/#']];
        yield 'other scheme' => [['publicBaseUri' => 'ftp://example.com']];
        yield 'no algorithm' => [['algorithms' => []]];
        yield 'none' => [['algorithms' => ['ES256', 'none']]];
        yield 'HMAC' => [['algorithms' => ['HS256']]];
        yield 'maximum age' => [['maxAge' => 0]];
        yield 'leeway' => [['leeway' => -1]];
    }

    /**
     * @param array{publicBaseUri?: string, algorithms?: list<string>, maxAge?: int, leeway?: int} $arguments
     */
    #[DataProvider('invalidConfigurationProvider')]
    public function testInvalidConfiguration(array $arguments): void
    {
        $this->expectException(InvalidArgumentException::class);
        new DPoPProofValidator(...['proofRepository' => $this->proofRepository, 'publicBaseUri' => null, ...$arguments]);
    }

    /**
     * Nothing in a request may cause a warning or an error other than an OAuthServerException.
     */
    public function testRandomChanges(): void
    {
        mt_srand(9449);
        $validator = $this->createValidator();
        $proof = self::createProof();
        [$header, $claims] = explode('.', $proof);
        $header = self::decode($header);
        $claims = self::decode($claims);
        $rejected = 0;

        for ($i = 0; $i < 600; ++$i) {
            $mutated = match ($i % 3) {
                0 => self::mutate($proof),
                1 => self::key()->createRawProof(self::mutate($header), $claims),
                default => self::key()->createRawProof($header, self::mutate($claims)),
            };

            try {
                $validator->check(self::createRequest([$mutated]));
            } catch (OAuthServerException $exception) {
                self::assertSame('invalid_dpop_proof', $exception->getErrorType());
                ++$rejected;
            }
        }

        // Some changes are harmless, such as those of the jti
        self::assertGreaterThan(400, $rejected);
    }

    private static function mutate(string $value): string
    {
        $position = mt_rand(0, strlen($value) - 1);

        return match (mt_rand(0, 2)) {
            // Only visible characters, others are refused by PSR-7 implementations
            0 => substr($value, 0, $position) . chr(mt_rand(33, 126)) . substr($value, $position + 1),
            1 => substr($value, 0, $position) . substr($value, $position + mt_rand(1, 20)),
            default => substr($value, 0, $position) . implode('', ['[', $value[$position]]) . substr($value, $position),
        };
    }

    private static function decode(string $encoded): string
    {
        return (string) base64_decode(strtr($encoded, '-_', '+/'), true);
    }

    private static function getPublicPem(): string
    {
        $jwk = self::key()->jwk;
        $der = hex2bin('3059301306072a8648ce3d020106082a8648ce3d030107034200') . "\x04"
            . self::decode($jwk['x']) . self::decode($jwk['y']);
        $key = openssl_pkey_get_public(
            "-----BEGIN PUBLIC KEY-----\n" . base64_encode($der) . "\n-----END PUBLIC KEY-----"
        );
        self::assertNotFalse($key);

        return ((array) openssl_pkey_get_details($key))['key'];
    }
}
