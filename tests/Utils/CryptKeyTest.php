<?php

declare(strict_types=1);

namespace LeagueTests\Utils;

use League\OAuth2\Server\CryptKey;
use LeagueTests\Stubs\PemBundle;
use LeagueTests\Stubs\Terminal;
use LogicException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Throwable;

use function array_push;
use function bin2hex;
use function chdir;
use function chmod;
use function copy;
use function file_get_contents;
use function getcwd;
use function implode;
use function ini_set;
use function is_string;
use function json_encode;
use function mkdir;
use function openssl_pkey_export;
use function openssl_pkey_new;
use function print_r;
use function random_bytes;
use function restore_error_handler;
use function rmdir;
use function set_error_handler;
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

    /**
     * OpenSSL must not see an encrypted private key when it looks for a public key, or it asks for the pass phrase.
     */
    public function testEncryptedPrivateKeyNextToThePublicKey(): void
    {
        $privateKey = PemBundle::export(PemBundle::newKey(), PemBundle::PASS_PHRASE);
        $arguments = [[$privateKey, null], [$privateKey, 'wrong']];
        $expected = ['Invalid key supplied', 'Invalid key supplied'];

        foreach (PemBundle::all() as $bundle) {
            if ($bundle->isEncrypted) {
                array_push($arguments, [$bundle->contents, null], [$bundle->contents, 'wrong']);
                array_push($expected, 'accepted', 'accepted');
            }
        }

        $output = Terminal::run(
            <<<'PHP'
                foreach (json_decode($argv[2], true) as [$contents, $passPhrase]) {
                    try {
                        new League\OAuth2\Server\CryptKey($contents, $passPhrase);
                        echo "accepted\n";
                    } catch (LogicException $exception) {
                        echo $exception->getMessage(), "\n";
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

    /**
     * @return array<string, array{string, int, ?string}>
     */
    public static function keyPermissionsProvider(): array
    {
        return [
            'public key, world readable'           => ['public.key', 0644, null],
            'public key, world readable, no write' => ['public.key', 0444, null],
            'public key, group writable'           => ['public.key', 0664, null],
            'public key, owner only'               => ['public.key', 0600, null],
            'public key, world writable'           => ['public.key', 0666, 'changing to 644 instead of 666'],
            'public key, only world writable'      => ['public.key', 0602, 'changing to 644 instead of 602'],
            'private key, owner only'              => ['private.key', 0600, null],
            'private key, group'                   => ['private.key', 0660, null],
            'private key, world readable'          => ['private.key', 0644, 'changing to 600 or 660 instead of 644'],
            'private key, world writable'          => ['private.key', 0666, 'changing to 600 or 660 instead of 666'],
        ];
    }

    #[DataProvider('keyPermissionsProvider')]
    public function testKeyPermissions(string $stub, int $permissions, ?string $expectedNotice): void
    {
        if (PHP_OS_FAMILY === 'Windows') {
            self::markTestSkipped('Permissions are not checked on Windows');
        }

        $path = sys_get_temp_dir() . '/' . bin2hex(random_bytes(8)) . '.key';
        copy(__DIR__ . '/../Stubs/' . $stub, $path);
        chmod($path, $permissions);

        $notices = [];
        set_error_handler(static function (int $level, string $message) use (&$notices): bool {
            $notices[] = $message;

            return true;
        });

        try {
            new CryptKey($path);
            $noticesWithCheck = $notices;
            new CryptKey($path, null, false);
        } finally {
            restore_error_handler();
            unlink($path);
        }

        self::assertSame($noticesWithCheck, $notices, 'There must be no notice if the check is disabled');

        if ($expectedNotice === null) {
            self::assertSame([], $notices);
        } else {
            self::assertCount(1, $notices);
            self::assertStringContainsString($expectedNotice, $notices[0]);
        }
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
