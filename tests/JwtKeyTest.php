<?php

declare(strict_types=1);

namespace LeagueTests;

use Lcobucci\JWT\Signer;
use League\OAuth2\Server\CryptKey;
use League\OAuth2\Server\JwtKey;
use LeagueTests\Stubs\CustomCryptKey;
use LeagueTests\Stubs\KeyPair;
use LeagueTests\Stubs\PemBundle;
use LeagueTests\Stubs\Terminal;
use LogicException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use RuntimeException;
use WeakReference;

use function base64_encode;
use function implode;
use function json_encode;
use function openssl_pkey_export;
use function openssl_pkey_get_private;
use function strlen;

class JwtKeyTest extends TestCase
{
    private const ED25519_PRIVATE_KEY = <<<'PEM'
        -----BEGIN PRIVATE KEY-----
        MC4CAQAwBQYDK2VwBCIEIO4PDPR5G4AYbn4CcFEwUUz9inqhwQzdFNRpvhAkhYYJ
        -----END PRIVATE KEY-----
        PEM;

    private const ED25519_PUBLIC_KEY = <<<'PEM'
        -----BEGIN PUBLIC KEY-----
        MCowBQYDK2VwAyEAdBiWVgrXWIw16/ktCrUuYdVZEXZ4gZYbZ+unn+VVgyE=
        -----END PUBLIC KEY-----
        PEM;

    /**
     * Has the field, the coefficients and the order of P-256, but another generator. Such keys made CVE-2020-0601
     * possible. OpenSSL reports 256 bits for it.
     */
    private const P256_KEY_WITH_OTHER_GENERATOR = <<<'PEM'
        -----BEGIN PUBLIC KEY-----
        MIIBSzCCAQMGByqGSM49AgEwgfcCAQEwLAYHKoZIzj0BAQIhAP////8AAAABAAAA
        AAAAAAAAAAAA////////////////MFsEIP////8AAAABAAAAAAAAAAAAAAAA////
        ///////////8BCBaxjXYqjqT57PrvVV2mIa8ZR0GsMxTsPY7zjw+J9JgSwMVAMSd
        NgiG5wSTamZ44ROdJreBn36QBEEE2E+umGG9HbxQrMwSonm1T0ElPkX1fj0aFqsR
        KRZkawCggITOPPjoDkvTSMBQFo8dr+L0a1maHXEV0lgo4bFlwAIhAP////8AAAAA
        //////////+85vqtpxeehPO5ysL8YyVRAgEBA0IABNhPrphhvR28UKzMEqJ5tU9B
        JT5F9X49GharESkWZGsAoICEzjz46A5L00jAUBaPHa/i9GtZmh1xFdJYKOGxZcA=
        -----END PUBLIC KEY-----
        PEM;

    /**
     * @return iterable<string, array{KeyPair, class-string<Signer>, string, int}>
     */
    public static function provideSupportedKeys(): iterable
    {
        yield 'RSA' => [KeyPair::rsa(), Signer\Rsa\Sha256::class, 'RS256', 256];
        yield 'P-256' => [KeyPair::ec('prime256v1'), Signer\Ecdsa\Sha256::class, 'ES256', 64];
        yield 'P-384' => [KeyPair::ec('secp384r1'), Signer\Ecdsa\Sha384::class, 'ES384', 96];
        yield 'P-521' => [KeyPair::ec('secp521r1'), Signer\Ecdsa\Sha512::class, 'ES512', 132];
    }

    /**
     * @param class-string<Signer> $signerClass
     */
    #[DataProvider('provideSupportedKeys')]
    public function testTheKeyDecidesTheAlgorithm(
        KeyPair $pair,
        string $signerClass,
        string $algorithm,
        int $signatureLength
    ): void {
        $signing = JwtKey::forSigning(new CryptKey($pair->private));
        $verification = JwtKey::forVerification(new CryptKey($pair->public));

        self::assertInstanceOf($signerClass, $signing->signer);
        self::assertInstanceOf($signerClass, $verification->signer);
        self::assertSame($algorithm, $signing->signer->algorithmId());

        $signature = $signing->signer->sign('payload', $signing->key);

        self::assertSame($signatureLength, strlen($signature));
        self::assertTrue($verification->signer->verify($signature, 'payload', $verification->key));
        self::assertFalse($verification->signer->verify($signature, 'other payload', $verification->key));
    }

    #[DataProvider('provideSupportedKeys')]
    public function testKeyWithPassPhrase(KeyPair $pair): void
    {
        $encrypted = self::encrypt($pair->private, 'secret');
        $signing = JwtKey::forSigning(new CustomCryptKey($encrypted, 'secret'));
        $verification = JwtKey::forVerification(new CryptKey($pair->public));

        self::assertTrue($verification->signer->verify(
            $signing->signer->sign('payload', $signing->key),
            'payload',
            $verification->key
        ));
    }

    /**
     * RFC 7518, section 3.4: R and S must not be shortened to omit leading zero octets.
     */
    public function testSignaturesWithLeadingZerosKeepTheirLength(): void
    {
        $pair = KeyPair::ec('prime256v1');
        $signing = JwtKey::forSigning(new CryptKey($pair->private));
        $verification = JwtKey::forVerification(new CryptKey($pair->public));

        // One in 128 signatures has a zero octet at the start of R or S
        for ($i = 0; $i < 5000; $i++) {
            $signature = $signing->signer->sign('payload', $signing->key);

            self::assertSame(64, strlen($signature));

            if ($signature[0] === "\0" || $signature[32] === "\0") {
                self::assertTrue($verification->signer->verify($signature, 'payload', $verification->key));

                return;
            }
        }

        self::fail('No signature with a leading zero was created');
    }

    /**
     * @return iterable<string, array{string, string|null, string}>
     */
    public static function provideUnusablePrivateKeys(): iterable
    {
        $notSupported = 'Private key is not supported, use an RSA key or an EC key with the curve P-256, P-384 or P-521';

        yield 'secp256k1, which has the key length of ES256' => [KeyPair::ec('secp256k1')->private, null, $notSupported];
        yield 'brainpoolP256r1' => [KeyPair::ec('brainpoolP256r1')->private, null, $notSupported];
        yield 'brainpoolP384r1' => [KeyPair::ec('brainpoolP384r1')->private, null, $notSupported];
        yield 'secp224r1' => [KeyPair::ec('secp224r1')->private, null, $notSupported];
        yield 'Ed25519' => [self::ED25519_PRIVATE_KEY, null, $notSupported];
        yield 'RSA with 1024 bits' => [
            KeyPair::shortRsa()->private,
            null,
            'Private key is too short, RSA keys need at least 2048 bits',
        ];
        yield 'RSA public key' => [KeyPair::rsa()->public, null, 'Private key could not be read'];
        yield 'EC public key' => [KeyPair::ec('prime256v1')->public, null, 'Private key could not be read'];
        yield 'wrong pass phrase' => [
            self::encrypt(KeyPair::ec('prime256v1')->private, 'secret'),
            'wrong',
            'Private key could not be read',
        ];
        yield 'missing pass phrase' => [
            self::encrypt(KeyPair::ec('prime256v1')->private, 'secret'),
            null,
            'Private key could not be read',
        ];
        yield 'not a key' => [
            "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n",
            null,
            'Private key could not be read',
        ];
    }

    #[DataProvider('provideUnusablePrivateKeys')]
    public function testUnusablePrivateKey(string $contents, ?string $passPhrase, string $message): void
    {
        $key = new CustomCryptKey($contents, $passPhrase);

        // The second attempt must not get the algorithm from a cache
        foreach ([JwtKey::forSigning(...), JwtKey::forSigning(...), JwtKey::assertCanSign(...)] as $use) {
            try {
                $use($key);
            } catch (LogicException $exception) {
                self::assertSame($message, $exception->getMessage());

                continue;
            }

            self::fail('The key was accepted');
        }
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function provideUnusablePublicKeys(): iterable
    {
        $notSupported = 'Public key is not supported, use an RSA key or an EC key with the curve P-256, P-384 or P-521';

        yield 'secp256k1, which has the key length of ES256' => [KeyPair::ec('secp256k1')->public, $notSupported];
        yield 'brainpoolP256r1' => [KeyPair::ec('brainpoolP256r1')->public, $notSupported];
        yield 'Ed25519' => [self::ED25519_PUBLIC_KEY, $notSupported];
        yield 'RSA with 1024 bits' => [
            KeyPair::shortRsa()->public,
            'Public key is too short, RSA keys need at least 2048 bits',
        ];
        yield 'RSA private key' => [KeyPair::rsa()->private, 'Public key could not be read'];
        yield 'EC private key' => [KeyPair::ec('prime256v1')->private, 'Public key could not be read'];
        yield 'not a key' => [
            "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n",
            'Public key could not be read',
        ];
    }

    #[DataProvider('provideUnusablePublicKeys')]
    public function testUnusablePublicKey(string $contents, string $message): void
    {
        $key = new CustomCryptKey($contents);

        foreach ([JwtKey::forVerification(...), JwtKey::forVerification(...), JwtKey::assertCanVerify(...)] as $use) {
            try {
                $use($key);
            } catch (LogicException $exception) {
                self::assertSame($message, $exception->getMessage());

                continue;
            }

            self::fail('The key was accepted');
        }
    }

    public function testCurveParametersThatOnlyLookLikeP256(): void
    {
        // Depending on its version, OpenSSL reads the key and gives no curve name, or does not read it at all
        $this->expectException(LogicException::class);

        JwtKey::forVerification(new CustomCryptKey(self::P256_KEY_WITH_OTHER_GENERATOR));
    }

    public function testEmptyPrivateKey(): void
    {
        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('Private key is empty');

        JwtKey::forSigning(new CustomCryptKey(''));
    }

    public function testEmptyPublicKey(): void
    {
        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('Public key is empty');

        JwtKey::forVerification(new CustomCryptKey(''));
    }

    public function testKeyThatOnlyTheApplicationCanUse(): void
    {
        $key = new CustomCryptKey('arn:aws:kms:eu-central-1:111122223333:key/1');

        // Nothing is known about the key until somebody tries to use it
        JwtKey::assertCanSign($key);
        JwtKey::assertCanVerify($key);

        $this->expectException(LogicException::class);
        $this->expectExceptionMessage('Private key could not be read');

        JwtKey::forSigning($key);
    }

    public function testKeyWithChangedContentsGetsTheNewAlgorithm(): void
    {
        $key = new CustomCryptKey(KeyPair::rsa()->private);

        self::assertSame('RS256', JwtKey::forSigning($key)->signer->algorithmId());

        $key->contents = KeyPair::ec('prime256v1')->private;

        self::assertSame('ES256', JwtKey::forSigning($key)->signer->algorithmId());

        $key->contents = KeyPair::ec('secp256k1')->private;

        $this->expectException(LogicException::class);

        JwtKey::forSigning($key);
    }

    public function testPrivateKeyThatWasUsedIsStillNotAPublicKey(): void
    {
        $key = new CryptKey(KeyPair::ec('prime256v1')->private);

        JwtKey::forSigning($key);

        $this->expectException(LogicException::class);
        $this->expectExceptionMessage('Public key could not be read');

        JwtKey::forVerification($key);
    }

    public function testPublicKeyThatWasUsedIsStillNotAPrivateKey(): void
    {
        $key = new CryptKey(KeyPair::ec('prime256v1')->public);

        JwtKey::forVerification($key);

        $this->expectException(LogicException::class);
        $this->expectExceptionMessage('Private key could not be read');

        JwtKey::forSigning($key);
    }

    /**
     * OpenSSL must not see an encrypted private key when it looks for a public key, or it asks for the pass phrase.
     */
    public function testEncryptedPrivateKeyNextToThePublicKey(): void
    {
        $arguments = [];
        $expected = [];

        foreach (PemBundle::all() as $name => $bundle) {
            if ($bundle->isEncrypted) {
                $signing = JwtKey::forSigning(new CustomCryptKey($bundle->contents, PemBundle::PASS_PHRASE));
                $signature = base64_encode($signing->signer->sign('payload', $signing->key));
                $arguments[] = [$name, $bundle->contents, $signature];
                $expected[] = $name . ': valid signature';
            }
        }

        $arguments[] = ['alone', self::encrypt(KeyPair::rsa()->private, 'secret'), ''];
        $expected[] = 'alone: Public key could not be read';

        $output = Terminal::run(
            <<<'PHP'
                foreach (json_decode($argv[2], true) as [$name, $contents, $signature]) {
                    try {
                        $key = League\OAuth2\Server\JwtKey::forVerification(new LeagueTests\Stubs\CustomCryptKey($contents));
                        $isValid = $key->signer->verify(base64_decode($signature), 'payload', $key->key);
                        echo $name, ': ', $isValid ? 'valid' : 'invalid', " signature\n";
                    } catch (LogicException $exception) {
                        echo $name, ': ', $exception->getMessage(), "\n";
                    }
                }
                PHP,
            json_encode($arguments, JSON_THROW_ON_ERROR)
        );

        if ($output === null) {
            self::markTestSkipped('There is no terminal that OpenSSL could ask on');
        }

        self::assertSame(implode("\n", $expected), $output);
    }

    public function testContentsAreReadOnceAndTheKeyIsNotKept(): void
    {
        $key = new CustomCryptKey(KeyPair::ec('prime256v1')->private);
        $reference = WeakReference::create($key);

        $jwtKey = JwtKey::forSigning($key);

        // Otherwise the algorithm could belong to other contents than the key that is used with it
        self::assertSame(1, $key->reads);
        self::assertSame($key->contents, $jwtKey->key->contents());

        unset($key);

        self::assertNull($reference->get());
    }

    private static function encrypt(string $privateKey, string $passPhrase): string
    {
        $key = openssl_pkey_get_private($privateKey);

        if ($key === false || openssl_pkey_export($key, $encrypted, $passPhrase) === false) {
            self::fail('The key was not encrypted');
        }

        return $encrypted;
    }
}
