<?php

declare(strict_types=1);

namespace LeagueTests\Utils;

use League\OAuth2\Server\CryptKey;
use LogicException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Throwable;

use function bin2hex;
use function chdir;
use function copy;
use function file_get_contents;
use function getcwd;
use function ini_set;
use function is_string;
use function mkdir;
use function openssl_pkey_export;
use function openssl_pkey_new;
use function print_r;
use function random_bytes;
use function rmdir;
use function sha1;
use function substr;
use function sys_get_temp_dir;
use function unlink;

class CryptKeyTest extends TestCase
{
    public function testNoFile(): void
    {
        $this->expectException(LogicException::class);

        new CryptKey('undefined file');
    }

    public function testKeyCreation(): void
    {
        $keyFile = __DIR__ . '/../Stubs/public.key';
        $key = new CryptKey($keyFile, 'secret');

        self::assertEquals('file://' . $keyFile, $key->getKeyPath());
        self::assertEquals('secret', $key->getPassPhrase());
    }

    public function testKeyString(): void
    {
        $keyContent = file_get_contents(__DIR__ . '/../Stubs/public.key');

        if (!is_string($keyContent)) {
            self::fail('The public key stub is not a string');
        }

        $key = new CryptKey($keyContent);

        self::assertEquals(
            $keyContent,
            $key->getKeyContents()
        );

        $keyContent = file_get_contents(__DIR__ . '/../Stubs/private.key.crlf');

        if (!is_string($keyContent)) {
            self::fail('The private key (crlf) stub is not a string');
        }

        $key = new CryptKey($keyContent);

        self::assertEquals(
            $keyContent,
            $key->getKeyContents()
        );
    }

    public function testUnsupportedKeyType(): void
    {
        $this->expectException(LogicException::class);
        $this->expectExceptionMessage('Invalid key supplied');

        try {
            // Create the keypair
            $res = openssl_pkey_new([
                'digest_alg' => 'sha512',
                'private_key_bits' => 2048,
                'private_key_type' => OPENSSL_KEYTYPE_DSA,
            ]);

            if ($res === false) {
                self::fail('The keypair was not created');
            }

            // Get private key
            openssl_pkey_export($res, $keyContent, 'mystrongpassword');
            $path = self::generateKeyPath($keyContent);

            new CryptKey($keyContent, 'mystrongpassword');
        } finally {
            if (isset($path)) {
                @unlink($path);
            }
        }
    }

    public function testECKeyType(): void
    {
        try {
            // Create the keypair
            $res = openssl_pkey_new([
                'digest_alg' => 'sha512',
                'curve_name' => 'prime256v1',
                'private_key_type' => OPENSSL_KEYTYPE_EC,
            ]);

            if ($res === false) {
                self::fail('The keypair was not created');
            }

            // Get private key
            openssl_pkey_export($res, $keyContent, 'mystrongpassword');

            $key = new CryptKey($keyContent, 'mystrongpassword');

            self::assertEquals('', $key->getKeyPath());
            self::assertEquals('mystrongpassword', $key->getPassPhrase());
        } catch (Throwable $e) {
            self::fail('The EC key was not created');
        }
    }

    public function testRSAKeyType(): void
    {
        try {
            // Create the keypair
            $res = openssl_pkey_new([
                 'digest_alg' => 'sha512',
                 'private_key_bits' => 2048,
                 'private_key_type' => OPENSSL_KEYTYPE_RSA,
            ]);

            if ($res === false) {
                self::fail('The keypair was not created');
            }

            // Get private key
            openssl_pkey_export($res, $keyContent, 'mystrongpassword');

            $key = new CryptKey($keyContent, 'mystrongpassword');

            self::assertEquals('', $key->getKeyPath());
            self::assertEquals('mystrongpassword', $key->getPassPhrase());
        } catch (Throwable $e) {
            self::fail('The RSA key was not created');
        }
    }

    /**
     * @return array<string, array{string, ?string}>
     */
    public static function unusableKeyProvider(): array
    {
        $encryptedKey = self::getEncryptedPrivateKey();
        $privateKey = self::getStub('private.key');

        return [
            'wrong pass phrase'      => [$encryptedKey, 'wrong'],
            'empty pass phrase'      => [$encryptedKey, ''],
            'missing pass phrase'    => [$encryptedKey, null],
            'truncated key'          => [substr($privateKey, 0, -60), null],
            'file prefix before key' => ['file://' . $privateKey, null],
            // The public key must not be used in place of the private key that was asked for
            'locked private key next to a public key' => [$encryptedKey . self::getStub('public.key'), 'wrong'],
        ];
    }

    #[DataProvider('unusableKeyProvider')]
    public function testUnusableKeyIsNotExposed(string $key, ?string $passPhrase): void
    {
        $ignoreArgs = ini_set('zend.exception_ignore_args', '0');

        try {
            new CryptKey($key, $passPhrase);
            self::fail('The key was accepted');
        } catch (LogicException $e) {
            self::assertSame('Invalid key supplied', $e->getMessage());
            self::assertNull($e->getPrevious());

            // The frame of the constructor is the first one, the others belong to PHPUnit and have the data set
            $frame = $e->getTrace()[0];
            self::assertSame('__construct', $frame['function']);
            self::assertArrayHasKey('args', $frame);
            self::assertStringNotContainsString(substr($key, 140, 20), print_r($frame['args'], true));
        } finally {
            ini_set('zend.exception_ignore_args', (string) $ignoreArgs);
        }
    }

    /**
     * @return array<string, array{string}>
     */
    public static function fileNameLikeKeyProvider(): array
    {
        return [
            'PEM header'      => ['-----BEGIN PRIVATE KEY-----'],
            'line feed'       => ["public\n.key"],
            'carriage return' => ["public\r.key"],
        ];
    }

    #[DataProvider('fileNameLikeKeyProvider')]
    public function testKeyContentIsNeverUsedAsPath(string $fileName): void
    {
        if (PHP_OS_FAMILY === 'Windows') {
            self::markTestSkipped('Windows does not allow these file names');
        }

        $workingDirectory = (string) getcwd();
        $directory = sys_get_temp_dir() . '/' . bin2hex(random_bytes(8));
        mkdir($directory);
        copy(__DIR__ . '/../Stubs/public.key', $directory . '/' . $fileName);
        chdir($directory);

        try {
            foreach ([$fileName, 'file://' . $directory . '/' . $fileName] as $path) {
                try {
                    new CryptKey($path, null, false);
                    self::fail('The value was used as a path');
                } catch (LogicException $e) {
                    self::assertSame('Invalid key supplied', $e->getMessage());
                }
            }
        } finally {
            chdir($workingDirectory);
            unlink($directory . '/' . $fileName);
            rmdir($directory);
        }
    }

    public function testEncryptedKeyWithPassPhrase(): void
    {
        $encryptedKey = self::getEncryptedPrivateKey();

        self::assertSame($encryptedKey, (new CryptKey($encryptedKey, 'right'))->getKeyContents());
    }

    private static function getStub(string $name): string
    {
        return (string) file_get_contents(__DIR__ . '/../Stubs/' . $name);
    }

    private static function getEncryptedPrivateKey(): string
    {
        openssl_pkey_export(self::getStub('private.key'), $encryptedKey, 'right');

        return $encryptedKey;
    }

    private static function generateKeyPath(string $keyContent): string
    {
        return 'file://' . sys_get_temp_dir() . '/' . sha1($keyContent) . '.key';
    }
}
