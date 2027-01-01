<?php

declare(strict_types=1);

namespace LeagueTests\Stubs;

use OpenSSLAsymmetricKey;
use OpenSSLCertificateSigningRequest;
use RuntimeException;

use function file_get_contents;
use function openssl_csr_new;
use function openssl_csr_sign;
use function openssl_pkey_export;
use function openssl_pkey_get_details;
use function openssl_pkey_get_private;
use function openssl_pkey_new;
use function openssl_x509_export;
use function str_replace;

/**
 * PEM files that have a private key together with its public key or certificate.
 */
final class PemBundle
{
    public const PASS_PHRASE = 'secret';

    /**
     * @var array<string, self>|null
     */
    private static ?array $bundles = null;

    private function __construct(
        public readonly string $contents,
        public readonly string $privateKey,
        public readonly string $publicKey,
        public readonly bool $isEncrypted
    ) {
    }

    /**
     * Every combination of key type, kind of public part, kind of private key, order and format.
     *
     * @return array<string, self>
     */
    public static function all(): array
    {
        if (self::$bundles !== null) {
            return self::$bundles;
        }

        self::$bundles = [];

        foreach (['RSA' => self::rsaKey(), 'EC' => self::newKey()] as $type => $key) {
            $privateKey = self::export($key);
            $publicKey = self::publicKey($key);

            foreach (['public key' => $publicKey, 'certificate' => self::certificate($key)] as $publicName => $public) {
                foreach (['plain' => $privateKey, 'encrypted' => self::export($key, self::PASS_PHRASE)] as $kind => $private) {
                    $orders = [
                        $publicName . ' first' => [$public, $private],
                        $kind . ' private key first' => [$private, $public],
                    ];

                    foreach ($orders as $order => [$first, $second]) {
                        $formats = [
                            'LF' => $first . $second,
                            'CRLF' => str_replace("\n", "\r\n", $first . $second),
                            'text around the blocks' => "Bag Attributes\n    friendlyName: a\n" . $first
                                . "subject=CN = a\nissuer=CN = a\n" . $second . 'end',
                        ];

                        foreach ($formats as $format => $contents) {
                            self::$bundles["$type, $publicName, $kind private key, $order, $format"] = new self(
                                $contents,
                                $privateKey,
                                $publicKey,
                                $kind === 'encrypted'
                            );
                        }
                    }
                }
            }
        }

        return self::$bundles;
    }

    public static function newKey(): OpenSSLAsymmetricKey
    {
        $key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']);

        return $key !== false ? $key : throw new RuntimeException('The key was not created');
    }

    public static function export(OpenSSLAsymmetricKey $key, ?string $passPhrase = null): string
    {
        if (openssl_pkey_export($key, $privateKey, $passPhrase) === false) {
            throw new RuntimeException('The key was not exported');
        }

        return $privateKey;
    }

    public static function publicKey(OpenSSLAsymmetricKey $key): string
    {
        $details = openssl_pkey_get_details($key);

        return $details !== false ? $details['key'] : throw new RuntimeException('The key has no details');
    }

    public static function certificate(OpenSSLAsymmetricKey $key): string
    {
        $request = openssl_csr_new(['commonName' => 'a'], $key);
        $certificate = $request instanceof OpenSSLCertificateSigningRequest
            ? openssl_csr_sign($request, null, $key, 30)
            : false;

        if ($certificate === false || openssl_x509_export($certificate, $pem) === false) {
            throw new RuntimeException('The certificate was not created');
        }

        return $pem;
    }

    private static function rsaKey(): OpenSSLAsymmetricKey
    {
        $key = openssl_pkey_get_private((string) file_get_contents(__DIR__ . '/private.key'));

        return $key !== false ? $key : throw new RuntimeException('The key could not be read');
    }
}
