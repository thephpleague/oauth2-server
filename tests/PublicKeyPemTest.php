<?php

declare(strict_types=1);

namespace LeagueTests;

use League\OAuth2\Server\PublicKeyPem;
use LeagueTests\Stubs\PemBundle;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

use function array_map;
use function openssl_pkey_get_public;
use function str_replace;
use function trim;

/**
 * These tests check what OpenSSL gets to see before they use it, so that it can't ask for a pass phrase here.
 */
class PublicKeyPemTest extends TestCase
{
    /**
     * @return array<string, array{PemBundle}>
     */
    public static function provideBundles(): array
    {
        return array_map(static fn (PemBundle $bundle): array => [$bundle], PemBundle::all());
    }

    #[DataProvider('provideBundles')]
    public function testPrivateKeyIsLeftOut(PemBundle $bundle): void
    {
        self::assertSame($bundle->publicKey, self::readPublicKey(PublicKeyPem::fromContents($bundle->contents)));
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function provideOtherPrivateKeys(): iterable
    {
        $key = PemBundle::newKey();
        $publicKey = PemBundle::publicKey($key);

        yield 'encrypted in the traditional format' => [
            "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00112233445566778899AABBCCDDEEFF\n\n"
                . "AAAA\n-----END RSA PRIVATE KEY-----\n" . $publicKey,
            $publicKey,
        ];
        yield 'with curve parameters' => [
            "-----BEGIN EC PARAMETERS-----\nBggqhkjOPQMBBw==\n-----END EC PARAMETERS-----\n"
                . PemBundle::export($key) . $publicKey,
            $publicKey,
        ];
        yield 'after a byte order mark and a public key' => ["\xEF\xBB\xBF" . $publicKey . PemBundle::export($key), $publicKey];
        yield 'before a public key without a line break at the end' => [
            PemBundle::export($key) . trim($publicKey),
            $publicKey,
        ];
        yield 'after an unusable certificate' => [
            "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n" . PemBundle::export($key) . $publicKey,
            $publicKey,
        ];
        yield 'after another public key with text behind it' => [
            trim(PemBundle::publicKey(PemBundle::newKey())) . " not used any more\n" . PemBundle::export($key) . $publicKey,
            $publicKey,
        ];
        yield 'after a public key with white space behind it' => [
            trim($publicKey) . " \t\n" . PemBundle::export($key) . PemBundle::publicKey(PemBundle::newKey()),
            $publicKey,
        ];
        yield 'before a certificate with the old label' => [
            PemBundle::export($key) . str_replace('CERTIFICATE', 'X509 CERTIFICATE', PemBundle::certificate($key)),
            $publicKey,
        ];
    }

    #[DataProvider('provideOtherPrivateKeys')]
    public function testOtherPrivateKeyIsLeftOut(string $contents, string $publicKey): void
    {
        self::assertSame($publicKey, self::readPublicKey(PublicKeyPem::fromContents($contents)));
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function provideTwoPublicBlocks(): iterable
    {
        $key = PemBundle::newKey();
        $blocks = [
            'public key' => PemBundle::publicKey($key),
            'certificate' => PemBundle::certificate($key),
        ];
        $otherKey = PemBundle::newKey();
        $otherBlocks = [
            'other public key' => PemBundle::publicKey($otherKey),
            'other certificate' => PemBundle::certificate($otherKey),
        ];

        foreach ($blocks as $name => $block) {
            foreach ($otherBlocks as $otherName => $otherBlock) {
                yield $name . ', ' . $otherName => [$block . $otherBlock, PemBundle::export($key)];
                yield $otherName . ', ' . $name => [$otherBlock . $block, PemBundle::export($key)];
            }
        }
    }

    #[DataProvider('provideTwoPublicBlocks')]
    public function testOpenSslTakesTheSameOfTwoPublicBlocksAsBefore(string $publicBlocks, string $privateKey): void
    {
        foreach ([$publicBlocks . $privateKey, $privateKey . $publicBlocks] as $contents) {
            // The private key is not encrypted, so OpenSSL has nothing to ask
            self::assertSame(
                self::readWithOpenSsl($contents),
                self::readPublicKey(PublicKeyPem::fromContents($contents))
            );
        }
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function provideContentsWithoutPublicPart(): iterable
    {
        $key = PemBundle::newKey();
        $privateKey = PemBundle::export($key);

        yield 'private key' => [$privateKey];
        yield 'encrypted private key' => [PemBundle::export($key, PemBundle::PASS_PHRASE)];
        yield 'private key inside of a block that is not closed' => [
            "-----BEGIN PUBLIC KEY-----\nAAAA\n" . $privateKey . "-----END PUBLIC KEY-----\n",
        ];
        yield 'encrypted public key' => [
            "-----BEGIN PUBLIC KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00112233445566778899AABBCCDDEEFF\n\n"
                . "AAAA\n-----END PUBLIC KEY-----\n" . $privateKey,
        ];
        yield 'different labels' => ["-----BEGIN PUBLIC KEY-----\nAAAA\n-----END CERTIFICATE-----\n" . $privateKey];
    }

    #[DataProvider('provideContentsWithoutPublicPart')]
    public function testContentsWithoutPublicPart(string $contents): void
    {
        self::assertSame('', PublicKeyPem::fromContents($contents));
    }

    public function testContentsWithoutPrivateKeyAreNotChanged(): void
    {
        $key = PemBundle::newKey();

        foreach (['', 'not a key', 'text' . PemBundle::publicKey($key), PemBundle::certificate($key) . 'text'] as $contents) {
            self::assertSame($contents, PublicKeyPem::fromContents($contents));
        }
    }

    private static function readPublicKey(string $pem): string
    {
        self::assertStringNotContainsString('PRIVATE KEY', $pem);

        return self::readWithOpenSsl($pem);
    }

    private static function readWithOpenSsl(string $pem): string
    {
        $key = openssl_pkey_get_public($pem);

        self::assertNotFalse($key, 'The key was not read');

        return PemBundle::publicKey($key);
    }
}
