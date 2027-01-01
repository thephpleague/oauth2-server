<?php

declare(strict_types=1);

namespace LeagueTests;

use Closure;
use DateInterval;
use Laminas\Diactoros\Response;
use Laminas\Diactoros\ServerRequest;
use League\OAuth2\Server\AuthorizationServer;
use League\OAuth2\Server\AuthorizationValidators\AuthorizationValidatorInterface;
use League\OAuth2\Server\AuthorizationValidators\BearerTokenValidator;
use League\OAuth2\Server\CryptKey;
use League\OAuth2\Server\CryptKeyInterface;
use League\OAuth2\Server\Entities\AccessTokenEntityInterface;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\Grant\ClientCredentialsGrant;
use League\OAuth2\Server\Repositories\AccessTokenRepositoryInterface;
use League\OAuth2\Server\Repositories\ClientRepositoryInterface;
use League\OAuth2\Server\Repositories\ScopeRepositoryInterface;
use League\OAuth2\Server\ResourceServer;
use LeagueTests\Stubs\AccessTokenEntity;
use LeagueTests\Stubs\ClientEntity;
use LeagueTests\Stubs\CustomCryptKey;
use LeagueTests\Stubs\KeyPair;
use LeagueTests\Stubs\PemBundle;
use LeagueTests\Stubs\ScopeEntity;
use LeagueTests\Stubs\SelfSigningAccessTokenEntity;
use LogicException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ServerRequestInterface;

use function base64_decode;
use function base64_encode;
use function explode;
use function hash_hmac;
use function hex2bin;
use function is_array;
use function is_string;
use function json_decode;
use function json_encode;
use function ltrim;
use function openssl_pkey_get_details;
use function openssl_pkey_get_public;
use function openssl_sign;
use function ord;
use function preg_replace;
use function random_bytes;
use function rtrim;
use function str_pad;
use function str_repeat;
use function strlen;
use function strtolower;
use function strtr;
use function substr;
use function time;
use function trim;

/**
 * Issues access tokens with the authorization server and presents them, or forged ones, to the resource server.
 */
class SigningKeyIntegrationTest extends TestCase
{
    /**
     * The supported algorithms, with the group order of their curve
     */
    private const ALGORITHMS = [
        'RS256' => null,
        'ES256' => 'ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551',
        'ES384' => 'ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973',
        'ES512' => '01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa'
            . '51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409',
    ];

    private const CURVES = ['ES256' => 'prime256v1', 'ES384' => 'secp384r1', 'ES512' => 'secp521r1'];

    private const DIGESTS = [
        'RS256' => OPENSSL_ALGO_SHA256,
        'ES256' => OPENSSL_ALGO_SHA256,
        'ES384' => OPENSSL_ALGO_SHA384,
        'ES512' => OPENSSL_ALGO_SHA512,
    ];

    /**
     * @return iterable<string, array{string}>
     */
    public static function provideAlgorithms(): iterable
    {
        foreach (self::ALGORITHMS as $algorithm => $order) {
            yield $algorithm => [$algorithm];
        }
    }

    #[DataProvider('provideAlgorithms')]
    public function testIssuedTokenIsAccepted(string $algorithm): void
    {
        $token = $this->issueToken(new CryptKey(self::pair($algorithm)->private), new AccessTokenEntity());

        self::assertSame(['typ' => 'JWT', 'alg' => $algorithm], self::decode(explode('.', $token)[0]));

        $request = $this->validate($algorithm, $token);

        self::assertSame('client', $request->getAttribute('oauth_client_id'));
        self::assertSame('client', $request->getAttribute('oauth_user_id'));
        self::assertNotEmpty($request->getAttribute('oauth_access_token_id'));
    }

    /**
     * Makes sure that the forged tokens below are refused for what is wrong with them.
     */
    #[DataProvider('provideAlgorithms')]
    public function testHandmadeTokenIsAccepted(string $algorithm): void
    {
        $token = self::createToken(['alg' => $algorithm], self::signer(self::pair($algorithm), $algorithm));

        self::assertSame('token-id', $this->validate($algorithm, $token)->getAttribute('oauth_access_token_id'));
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function provideAlgorithmPairs(): iterable
    {
        foreach (self::ALGORITHMS as $configured => $order) {
            foreach (self::ALGORITHMS as $used => $otherOrder) {
                if ($configured !== $used) {
                    yield "{$used} token, {$configured} key" => [$configured, $used];
                }
            }
        }
    }

    #[DataProvider('provideAlgorithmPairs')]
    public function testTokenOfAnotherAlgorithmIsRejected(string $configured, string $used): void
    {
        $sign = self::signer(self::pair($used), $used);

        // Valid for the other key, with the header saying so, and with the header claiming the expected algorithm
        $this->assertRejected($configured, self::createToken(['alg' => $used], $sign));
        $this->assertRejected($configured, self::createToken(['alg' => $configured], $sign));
    }

    #[DataProvider('provideAlgorithmPairs')]
    public function testRightKeyWithAnotherAlgorithmIsRejected(string $configured, string $used): void
    {
        $pair = self::pair($configured);

        // The signature is good, only the header names another algorithm
        $this->assertRejected($configured, self::createToken(['alg' => $used], self::signer($pair, $configured)));

        // The right key, but with the hash function of another algorithm
        if (self::DIGESTS[$configured] !== self::DIGESTS[$used] && $configured !== 'RS256') {
            $sign = self::signer($pair, $configured, self::DIGESTS[$used]);

            $this->assertRejected($configured, self::createToken(['alg' => $configured], $sign));
            $this->assertRejected($configured, self::createToken(['alg' => $used], $sign));
        }
    }

    #[DataProvider('provideAlgorithms')]
    public function testUnsecuredTokenIsRejected(string $algorithm): void
    {
        foreach (['none', 'None', 'NONE', '', ' ', null, 0, true, [$algorithm], ['none'], strtolower($algorithm)] as $none) {
            foreach ([static fn (): string => '', self::signer(self::pair($algorithm), $algorithm)] as $sign) {
                $this->assertRejected($algorithm, self::createToken(['alg' => $none], $sign));
            }
        }

        $this->assertRejected($algorithm, self::createToken([], static fn (): string => ''));
        $this->assertRejected($algorithm, self::createToken([], self::signer(self::pair($algorithm), $algorithm)));
        $this->assertRejected($algorithm, self::createToken(['alg' => $algorithm], static fn (): string => ''));
    }

    /**
     * Everybody knows the public key, so it must never serve as the secret of an HMAC.
     */
    #[DataProvider('provideAlgorithms')]
    public function testPublicKeyAsHmacSecretIsRejected(string $algorithm): void
    {
        $pem = self::pair($algorithm)->public;
        $der = base64_decode((string) preg_replace('/-----.*?-----|\s/', '', $pem), true);

        foreach ([$pem, trim($pem), $der] as $secret) {
            self::assertIsString($secret);

            foreach (['HS256' => 'sha256', 'HS384' => 'sha384', 'HS512' => 'sha512'] as $hmac => $hash) {
                $sign = static fn (string $payload): string => hash_hmac($hash, $payload, $secret, true);

                $this->assertRejected($algorithm, self::createToken(['alg' => $hmac], $sign));
                $this->assertRejected($algorithm, self::createToken(['alg' => $algorithm], $sign));
            }
        }
    }

    public function testKeyFromTheTokenIsNotUsed(): void
    {
        $attacker = KeyPair::otherEc('prime256v1');
        $publicKey = openssl_pkey_get_public($attacker->public);

        self::assertNotFalse($publicKey);

        $details = openssl_pkey_get_details($publicKey);

        self::assertIsArray($details);

        $header = [
            'alg' => 'ES256',
            'kid' => 'attacker',
            'jku' => 'https://attacker.example/jwks.json',
            'jwk' => [
                'kty' => 'EC',
                'crv' => 'P-256',
                'x' => self::base64UrlEncode($details['ec']['x']),
                'y' => self::base64UrlEncode($details['ec']['y']),
            ],
        ];

        $this->assertRejected('ES256', self::createToken($header, self::signer($attacker, 'ES256')));
        $this->assertRejected('RS256', self::createToken($header, self::signer($attacker, 'ES256')));
    }

    /**
     * lcobucci/jwt alone would verify this key with ES256.
     */
    public function testTokenSignedOnAnotherCurveOfTheSameLengthIsRejected(): void
    {
        $sign = self::signer(KeyPair::ec('secp256k1'), 'ES256');

        $this->assertRejected('ES256', self::createToken(['alg' => 'ES256'], $sign));
        $this->assertRejected('ES256', self::createToken(['alg' => 'ES256K'], $sign));
    }

    #[DataProvider('provideAlgorithms')]
    public function testMalformedSignaturesAreRejected(string $algorithm): void
    {
        $order = (string) hex2bin(self::ALGORITHMS[$algorithm] ?? '');
        $length = $order === '' ? 256 : 2 * strlen($order);
        $sign = self::signer(self::pair($algorithm), $algorithm);
        $half = $length >> 1;
        $one = str_pad("\1", $half, "\0", STR_PAD_LEFT);
        $zero = str_repeat("\0", $half);

        /** @var array<string, Closure(string): string> $signatures */
        $signatures = [
            'one octet' => static fn (): string => "\0",
            'too short' => static fn (string $payload): string => substr($sign($payload), 0, -1),
            'without the first octet' => static fn (string $payload): string => substr($sign($payload), 1),
            'only R' => static fn (string $payload): string => substr($sign($payload), 0, $half),
            'too long' => static fn (string $payload): string => $sign($payload) . "\0",
            'leading zero' => static fn (string $payload): string => "\0" . $sign($payload),
            'twice' => static fn (string $payload): string => $sign($payload) . $sign($payload),
            'very long' => static fn (): string => str_repeat('a', 100000),
            'zeros' => static fn (): string => $zero . $zero,
            'R is zero' => static fn (string $payload): string => $zero . substr($sign($payload), $half),
            'S is zero' => static fn (string $payload): string => substr($sign($payload), 0, $half) . $zero,
            'ones' => static fn (): string => $one . $one,
            'maximum' => static fn (): string => str_repeat("\xff", $length),
            'R and S swapped' => static fn (string $payload): string => substr($sign($payload), $half)
                . substr($sign($payload), 0, $half),
            'changed bit' => static fn (string $payload): string => $sign($payload) ^ str_pad("\1", $length, "\0"),
        ];

        if ($order !== '') {
            // ECDSA implementations that don't check the range of R and S take these for valid
            $signatures['group order'] = static fn (): string => $order . $order;
            $signatures['R is zero, S is the group order'] = static fn (): string => $zero . $order;

            // The encoding of OpenSSL, which JWTs don't use
            $signatures['DER'] = static function (string $payload) use ($algorithm): string {
                openssl_sign($payload, $signature, self::pair($algorithm)->private, self::DIGESTS[$algorithm]);

                return $signature;
            };
        }

        foreach ($signatures as $case => $malformed) {
            $this->assertRejected($algorithm, self::createToken(['alg' => $algorithm], $malformed), $case);
        }
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function provideUnusablePrivateKeys(): iterable
    {
        yield 'unsupported curve' => [KeyPair::ec('secp256k1')->private];
        yield 'short RSA key' => [KeyPair::shortRsa()->private];
        yield 'public key' => [KeyPair::ec('prime256v1')->public];
    }

    #[DataProvider('provideUnusablePrivateKeys')]
    public function testUnusablePrivateKeyFailsBeforeATokenIsStored(string $contents): void
    {
        foreach ([$contents, new CryptKey($contents), new CustomCryptKey($contents)] as $key) {
            try {
                $this->issueToken($key, new AccessTokenEntity(), stored: false);
            } catch (LogicException $exception) {
                self::assertStringStartsWith('Private key ', $exception->getMessage());

                continue;
            }

            self::fail('The key was accepted');
        }
    }

    /**
     * Files with both parts of the key pair, such as a certificate and its key, are common. Encrypted private keys are
     * tested in JwtKeyTest, where OpenSSL can't block the tests with a question for the pass phrase.
     */
    public function testKeyFileWithBothPartsWorksOnBothServers(): void
    {
        $repository = self::createStub(AccessTokenRepositoryInterface::class);
        $repository->method('isAccessTokenRevoked')->willReturn(false);

        foreach (PemBundle::all() as $name => $bundle) {
            if ($bundle->isEncrypted) {
                continue;
            }

            $token = $this->issueToken($bundle->contents, new AccessTokenEntity());
            $request = (new ResourceServer($repository, $bundle->contents))->validateAuthenticatedRequest(
                (new ServerRequest())->withHeader('Authorization', 'Bearer ' . $token)
            );

            self::assertSame('client', $request->getAttribute('oauth_client_id'), $name);
        }
    }

    public function testUnusablePublicKeyFailsInTheConstructor(): void
    {
        $repository = self::createStub(AccessTokenRepositoryInterface::class);
        $contents = KeyPair::ec('secp256k1')->public;

        foreach ([$contents, new CryptKey($contents), new CustomCryptKey($contents)] as $key) {
            foreach ([null, new BearerTokenValidator($repository)] as $validator) {
                try {
                    new ResourceServer($repository, $key, $validator);
                } catch (LogicException $exception) {
                    self::assertStringStartsWith('Public key is not supported', $exception->getMessage());

                    continue;
                }

                self::fail('The key was accepted');
            }
        }
    }

    public function testKeyIsNotCheckedForAValidatorThatDoesNotGetIt(): void
    {
        $request = new ServerRequest();
        $validator = self::createStub(AuthorizationValidatorInterface::class);
        $validator->method('validateAuthorization')->willReturn($request);

        $server = new ResourceServer(
            self::createStub(AccessTokenRepositoryInterface::class),
            new CryptKey(KeyPair::ec('secp256k1')->public),
            $validator
        );

        self::assertSame($request, $server->validateAuthenticatedRequest($request));
    }

    public function testCustomKeyAndEntityWithAnotherWayToSign(): void
    {
        $key = new CustomCryptKey('a key of an external service');

        self::assertSame(
            'signed with a key of an external service',
            $this->issueToken($key, new SelfSigningAccessTokenEntity())
        );
    }

    /**
     * The access token repository expects exactly one token to be stored, or none.
     */
    private function issueToken(
        CryptKeyInterface|string $privateKey,
        AccessTokenEntityInterface $accessToken,
        bool $stored = true
    ): string {
        $client = new ClientEntity();
        $client->setIdentifier('client');
        $client->setConfidential();

        $clientRepository = self::createStub(ClientRepositoryInterface::class);
        $clientRepository->method('getClientEntity')->willReturn($client);
        $clientRepository->method('validateClient')->willReturn(true);

        $accessToken->setClient($client);

        $accessTokenRepository = $this->createMock(AccessTokenRepositoryInterface::class);
        $accessTokenRepository->method('getNewToken')->willReturn($accessToken);
        $accessTokenRepository->expects($stored ? self::once() : self::never())->method('persistNewAccessToken');

        $scopeRepository = self::createStub(ScopeRepositoryInterface::class);
        $scopeRepository->method('getScopeEntityByIdentifier')->willReturn(new ScopeEntity());
        $scopeRepository->method('finalizeScopes')->willReturnArgument(0);

        $server = new AuthorizationServer(
            $clientRepository,
            $accessTokenRepository,
            $scopeRepository,
            $privateKey,
            base64_encode(random_bytes(36))
        );
        $server->enableGrantType(new ClientCredentialsGrant(), new DateInterval('PT5M'));

        $response = $server->respondToAccessTokenRequest(
            (new ServerRequest())->withParsedBody([
                'grant_type' => 'client_credentials',
                'client_id' => 'client',
                'client_secret' => 'secret',
            ]),
            new Response()
        );

        $body = json_decode((string) $response->getBody(), true);

        if (!is_array($body) || !is_string($body['access_token'] ?? null)) {
            self::fail('No access token was issued');
        }

        return $body['access_token'];
    }

    private function validate(string $configured, string $token): ServerRequestInterface
    {
        $repository = self::createStub(AccessTokenRepositoryInterface::class);
        $repository->method('isAccessTokenRevoked')->willReturn(false);

        return (new ResourceServer($repository, self::pair($configured)->public))->validateAuthenticatedRequest(
            (new ServerRequest())->withHeader('Authorization', 'Bearer ' . $token)
        );
    }

    private function assertRejected(string $configured, string $token, string $case = ''): void
    {
        try {
            $this->validate($configured, $token);
        } catch (OAuthServerException $exception) {
            self::assertSame(401, $exception->getHttpStatusCode(), $case);
            self::assertSame(9, $exception->getCode(), $case);

            return;
        }

        self::fail('The token was accepted: ' . $case);
    }

    private static function pair(string $algorithm): KeyPair
    {
        return $algorithm === 'RS256' ? KeyPair::rsa() : KeyPair::ec(self::CURVES[$algorithm]);
    }

    /**
     * Signs without the help of the library or lcobucci/jwt, which refuse to create the tokens that are needed here.
     *
     * @return Closure(string): string
     */
    private static function signer(KeyPair $pair, string $algorithm, ?int $digest = null): Closure
    {
        return static function (string $payload) use ($pair, $algorithm, $digest): string {
            openssl_sign($payload, $signature, $pair->private, $digest ?? self::DIGESTS[$algorithm]);

            if ($algorithm === 'RS256') {
                return $signature;
            }

            $size = strlen((string) hex2bin((string) self::ALGORITHMS[$algorithm]));
            $position = $signature[1] === "\x81" ? 3 : 2;
            $result = '';

            foreach (['R', 'S'] as $integer) {
                $length = ord($signature[$position + 1]);
                $value = ltrim(substr($signature, $position + 2, $length), "\0");
                $result .= str_pad($value, $size, "\0", STR_PAD_LEFT);
                $position += 2 + $length;
            }

            return $result;
        };
    }

    /**
     * @param array<string, mixed>    $header
     * @param Closure(string): string $sign
     */
    private static function createToken(array $header, Closure $sign): string
    {
        $payload = self::encode(['typ' => 'JWT', ...$header]) . '.' . self::encode([
            'aud' => 'client',
            'jti' => 'token-id',
            'iat' => time(),
            'nbf' => time(),
            'exp' => time() + 300,
            'sub' => 'user',
            'scopes' => [],
        ]);

        return $payload . '.' . self::base64UrlEncode($sign($payload));
    }

    /**
     * @param array<string, mixed> $data
     */
    private static function encode(array $data): string
    {
        return self::base64UrlEncode(json_encode($data, JSON_THROW_ON_ERROR));
    }

    private static function decode(string $data): mixed
    {
        return json_decode((string) base64_decode(strtr($data, '-_', '+/'), true), true);
    }

    private static function base64UrlEncode(string $data): string
    {
        return rtrim(strtr(base64_encode($data), '+/', '-_'), '=');
    }
}
