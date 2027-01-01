<?php

declare(strict_types=1);

namespace LeagueTests\DPoP;

use InvalidArgumentException;
use League\OAuth2\Server\DPoP\JsonWebKey;
use LeagueTests\Stubs\DPoPKey;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

use function array_keys;
use function array_merge;
use function chr;
use function intdiv;
use function openssl_error_string;
use function ord;
use function sprintf;
use function str_repeat;
use function substr;

class JsonWebKeyTest extends TestCase
{
    /**
     * The example of RFC 7638, section 3.1
     */
    private const RFC_7638_JWK = [
        'kty' => 'RSA',
        'n' => '0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCi'
            . 'FV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgn'
            . 'Yb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqb'
            . 'w0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw',
        'e' => 'AQAB',
        'alg' => 'RS256',
        'kid' => '2011-04-29',
    ];

    /**
     * The key in the examples of RFC 9449
     */
    private const RFC_9449_JWK = [
        'kty' => 'EC',
        'x' => 'l8tFrhx-34tV3hRICRDY9zCkDlpBhF42UQUfWVAWBFs',
        'y' => '9VE4jf_Ok_o64zbTTlcuNJajHmt6v9TDVrU0CdvGRDA',
        'crv' => 'P-256',
    ];

    /**
     * The x coordinate of its public key starts with a zero byte
     */
    private const KEY_WITH_LEADING_ZERO = <<<'PEM'
        -----BEGIN PRIVATE KEY-----
        MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgLa8YcnpKagZJEv3/
        +CSNu8pWSuAQYmBQNRw588dCBF6hRANCAAQAFzWfAOVCsEvCSR8saAeTTassgZtS
        dlx5GQMFvAhKOg8oQdK24GoWcy5zf5CvSTQIJQtyCwWD//nvNZDMg4uT
        -----END PRIVATE KEY-----
        PEM;

    public function testThumbprintsOfTheSpecifications(): void
    {
        self::assertSame(
            'NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs',
            JsonWebKey::fromArray(self::RFC_7638_JWK, 'RS256')->getThumbprint()
        );
        self::assertSame(
            '0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I',
            JsonWebKey::fromArray(self::RFC_9449_JWK, 'ES256')->getThumbprint()
        );
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function algorithmProvider(): iterable
    {
        foreach (JsonWebKey::getSupportedAlgorithms() as $algorithm) {
            yield $algorithm => [$algorithm];
        }
    }

    #[DataProvider('algorithmProvider')]
    public function testVerifiesSignatures(string $algorithm): void
    {
        $privateKey = new DPoPKey($algorithm);
        $key = JsonWebKey::fromArray($privateKey->jwk, $algorithm);
        $signature = $privateKey->sign('payload');

        self::assertSame($privateKey->getThumbprint(), $key->getThumbprint());
        self::assertTrue($key->verify('payload', $signature));
        self::assertFalse($key->verify('other payload', $signature));
        self::assertFalse($key->verify('payload', $signature . "\0"));
        // The conversion to ASN.1 removes zeros at the beginning of the second integer
        $half = intdiv(strlen($signature), 2);
        self::assertFalse($key->verify('payload', substr($signature, 0, $half) . "\0" . substr($signature, $half)));
        self::assertFalse($key->verify('payload', substr($signature, 1)));
        self::assertFalse($key->verify('payload', ''));
        self::assertFalse($key->verify('payload', substr($signature, 0, -1) . chr(ord($signature[-1]) ^ 1)));
        self::assertFalse((JsonWebKey::fromArray((new DPoPKey($algorithm))->jwk, $algorithm))->verify('payload', $signature));
        self::assertFalse(openssl_error_string());
    }

    public function testCoordinateWithLeadingZero(): void
    {
        $privateKey = new DPoPKey('ES256', self::KEY_WITH_LEADING_ZERO);
        self::assertStringStartsWith('AB', $privateKey->jwk['x']);

        $key = JsonWebKey::fromArray($privateKey->jwk, 'ES256');
        self::assertSame($privateKey->getThumbprint(), $key->getThumbprint());
        self::assertTrue($key->verify('payload', $privateKey->sign('payload')));
    }

    /**
     * Such signatures make a careless ASN.1 conversion fail with a warning, or accept anything.
     *
     * @return iterable<string, array{string, string}>
     */
    public static function degenerateSignatureProvider(): iterable
    {
        $zero = str_repeat("\0", 32);
        $one = str_repeat("\0", 31) . "\1";
        $order = (string) hex2bin('ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551');

        foreach (['zero' => $zero, 'one' => $one, 'order' => $order, 'maximum' => str_repeat("\xFF", 32)] as $r => $rBytes) {
            foreach (['zero' => $zero, 'one' => $one, 'order' => $order] as $s => $sBytes) {
                yield sprintf('r=%s s=%s', $r, $s) => [$rBytes, $sBytes];
            }
        }
    }

    #[DataProvider('degenerateSignatureProvider')]
    public function testRejectsDegenerateSignatures(string $r, string $s): void
    {
        self::assertFalse(JsonWebKey::fromArray(self::RFC_9449_JWK, 'ES256')->verify('payload', $r . $s));
    }

    /**
     * @return iterable<string, array{array<array-key, mixed>, string}>
     */
    public static function invalidKeyProvider(): iterable
    {
        $ec = self::RFC_9449_JWK;
        $rsa = self::RFC_7638_JWK;
        $prime = (string) hex2bin('ffffffff00000001000000000000000000000000ffffffffffffffffffffffff');
        $zero = DPoPKey::base64Url(str_repeat("\0", 32));

        foreach (['d', 'p', 'q', 'dp', 'dq', 'qi', 'oth', 'k'] as $name) {
            yield 'EC with ' . $name => [[...$ec, $name => 'AQAB'], 'ES256'];
            yield 'RSA with ' . $name => [[...$rsa, $name => null], 'RS256'];
        }

        yield 'empty' => [[], 'ES256'];
        yield 'empty RSA' => [[], 'RS256'];
        yield 'list' => [['EC', 'P-256'], 'ES256'];
        yield 'symmetric' => [['kty' => 'oct'], 'ES256'];
        yield 'RSA key for ES256' => [$rsa, 'ES256'];
        yield 'EC key for RS256' => [$ec, 'RS256'];
        yield 'P-256 key for ES384' => [$ec, 'ES384'];
        yield 'P-384 key for ES256' => [(new DPoPKey('ES384'))->jwk, 'ES256'];
        yield 'P-384 key that claims to be P-256' => [array_merge((new DPoPKey('ES384'))->jwk, ['crv' => 'P-256']), 'ES256'];
        yield 'unknown curve' => [[...$ec, 'crv' => 'secp256k1'], 'ES256'];
        yield 'curve is an array' => [[...$ec, 'crv' => ['P-256']], 'ES256'];
        yield 'kty in lower case' => [[...$ec, 'kty' => 'ec'], 'ES256'];

        foreach (['x', 'y'] as $name) {
            yield $name . ' missing' => [[...$ec, $name => null], 'ES256'];
            yield $name . ' is an array' => [[...$ec, $name => [$ec[$name]]], 'ES256'];
            yield $name . ' is a number' => [[...$ec, $name => 1], 'ES256'];
            yield $name . ' is empty' => [[...$ec, $name => ''], 'ES256'];
            yield $name . ' with padding' => [[...$ec, $name => $ec[$name] . '='], 'ES256'];
            yield $name . ' with a line break' => [[...$ec, $name => $ec[$name] . "\n"], 'ES256'];
            yield $name . ' too short' => [[...$ec, $name => DPoPKey::base64Url(str_repeat('a', 31))], 'ES256'];
            yield $name . ' with an additional leading zero' => [
                [...$ec, $name => DPoPKey::base64Url("\0" . base64_decode(strtr($ec[$name], '-_', '+/'), true))],
                'ES256',
            ];
            yield $name . ' not on the curve' => [[...$ec, $name => DPoPKey::base64Url(str_repeat('a', 32))], 'ES256'];
            yield $name . ' is the prime' => [[...$ec, $name => DPoPKey::base64Url($prime)], 'ES256'];
        }

        // The same 32 bytes as the original, with bits set that a lenient decoder ignores
        yield 'x in a non-canonical encoding' => [[...$ec, 'x' => substr($ec['x'], 0, -1) . 't'], 'ES256'];
        yield 'x in standard base64' => [[...$ec, 'x' => strtr($ec['x'], '-_', '+/')], 'ES256'];
        yield 'point at the origin' => [[...$ec, 'x' => $zero, 'y' => $zero], 'ES256'];

        $modulus = (string) base64_decode(strtr($rsa['n'], '-_', '+/'), true);

        yield 'modulus missing' => [[...$rsa, 'n' => null], 'RS256'];
        yield 'modulus is an array' => [[...$rsa, 'n' => []], 'RS256'];
        yield 'modulus with a leading zero' => [[...$rsa, 'n' => DPoPKey::base64Url("\0" . $modulus)], 'RS256'];
        yield '1024 bits' => [(new DPoPKey('RS256', rsaBits: 1024))->jwk, 'RS256'];
        yield '2047 bits' => [[...$rsa, 'n' => DPoPKey::base64Url("\x7F" . substr($modulus, 1))], 'RS256'];
        yield 'more than 4096 bits' => [[...$rsa, 'n' => DPoPKey::base64Url("\1" . str_repeat($modulus, 2))], 'RS256'];
        yield 'exponent missing' => [[...$rsa, 'e' => null], 'RS256'];
        yield 'exponent 1' => [[...$rsa, 'e' => 'AQ'], 'RS256'];
        yield 'exponent with a leading zero' => [[...$rsa, 'e' => 'AAEAAQ'], 'RS256'];
        yield 'huge exponent' => [[...$rsa, 'e' => $rsa['n']], 'RS256'];
        yield 'exponent is a number' => [[...$rsa, 'e' => 65537], 'RS256'];
    }

    /**
     * @param array<array-key, mixed> $jwk
     */
    #[DataProvider('invalidKeyProvider')]
    public function testRejectsInvalidKeys(array $jwk, string $algorithm): void
    {
        try {
            JsonWebKey::fromArray($jwk, $algorithm);
            self::fail('The key was accepted');
        } catch (InvalidArgumentException $exception) {
            self::assertStringStartsWith('The ', $exception->getMessage());
        }

        self::assertFalse(openssl_error_string());
    }

    public function testIsThumbprint(): void
    {
        $thumbprint = '0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I';

        self::assertTrue(JsonWebKey::isThumbprint($thumbprint));

        foreach (['', substr($thumbprint, 1), $thumbprint . 'A', $thumbprint . "\n", substr($thumbprint, 0, -1) . 'J', '+' . substr($thumbprint, 1)] as $value) {
            self::assertFalse(JsonWebKey::isThumbprint($value));
        }
    }

    public function testSupportedAlgorithmsAreAsymmetric(): void
    {
        self::assertSame(
            ['ES256', 'ES384', 'ES512', 'RS256', 'RS384', 'RS512'],
            array_keys([...self::algorithmProvider()])
        );
    }
}
