<?php

declare(strict_types=1);

namespace LeagueTests\Stubs;

use RuntimeException;

use function file_get_contents;
use function openssl_pkey_export;
use function openssl_pkey_get_details;
use function openssl_pkey_new;

/**
 * A key pair for signing JWTs. Pairs are generated once per process.
 */
final class KeyPair
{
    /**
     * @var array<string, self>
     */
    private static array $pairs = [];

    private function __construct(public readonly string $private, public readonly string $public)
    {
    }

    public static function rsa(): self
    {
        return self::$pairs['rsa'] ??= new self(
            (string) file_get_contents(__DIR__ . '/private.key'),
            (string) file_get_contents(__DIR__ . '/public.key')
        );
    }

    public static function shortRsa(): self
    {
        return self::$pairs['short rsa'] ??= self::generate([
            'private_key_type' => OPENSSL_KEYTYPE_RSA,
            'private_key_bits' => 1024,
        ]);
    }

    public static function ec(string $curve): self
    {
        return self::$pairs[$curve] ??= self::generate([
            'private_key_type' => OPENSSL_KEYTYPE_EC,
            'curve_name' => $curve,
        ]);
    }

    /**
     * Another pair with the same parameters, which nobody trusts.
     */
    public static function otherEc(string $curve): self
    {
        return self::$pairs['other ' . $curve] ??= self::generate([
            'private_key_type' => OPENSSL_KEYTYPE_EC,
            'curve_name' => $curve,
        ]);
    }

    /**
     * @param array<string, int|string> $options
     */
    private static function generate(array $options): self
    {
        $key = openssl_pkey_new($options);
        $details = $key === false ? false : openssl_pkey_get_details($key);

        if ($key === false || $details === false || openssl_pkey_export($key, $private) === false) {
            throw new RuntimeException('The key pair was not created');
        }

        return new self($private, $details['key']);
    }
}
