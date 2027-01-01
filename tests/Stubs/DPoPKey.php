<?php

declare(strict_types=1);

namespace LeagueTests\Stubs;

use Lcobucci\JWT\Signer;
use Lcobucci\JWT\Signer\Key\InMemory;
use OpenSSLAsymmetricKey;
use RuntimeException;

use function array_filter;
use function array_merge;
use function base64_encode;
use function bin2hex;
use function hash;
use function json_encode;
use function openssl_pkey_export;
use function openssl_pkey_get_details;
use function openssl_pkey_get_private;
use function openssl_pkey_new;
use function random_bytes;
use function rtrim;
use function str_pad;
use function strtr;
use function time;

use const JSON_THROW_ON_ERROR;
use const OPENSSL_KEYTYPE_EC;
use const OPENSSL_KEYTYPE_RSA;
use const STR_PAD_LEFT;

/**
 * The client side of DPoP: a private key that signs proofs. Signs with lcobucci/jwt, so that the signatures do not come
 * from the code under test.
 */
class DPoPKey
{
    private const CURVES = [
        'ES256' => ['P-256', 'prime256v1', 32],
        'ES384' => ['P-384', 'secp384r1', 48],
        'ES512' => ['P-521', 'secp521r1', 66],
    ];

    /**
     * @var array<string, string>
     */
    public readonly array $jwk;

    /**
     * @var non-empty-string
     */
    private string $pem;

    public function __construct(private string $algorithm = 'ES256', ?string $pem = null, int $rsaBits = 2048)
    {
        $key = match (true) {
            $pem !== null => openssl_pkey_get_private($pem),
            isset(self::CURVES[$algorithm]) => openssl_pkey_new([
                'private_key_type' => OPENSSL_KEYTYPE_EC,
                'curve_name' => self::CURVES[$algorithm][1],
            ]),
            default => openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => $rsaBits]),
        };

        if (!$key instanceof OpenSSLAsymmetricKey || !openssl_pkey_export($key, $exported) || $exported === '') {
            throw new RuntimeException('Cannot create the key');
        }

        $this->pem = $exported;
        $details = (array) openssl_pkey_get_details($key);

        if (isset(self::CURVES[$algorithm])) {
            [$curve, , $size] = self::CURVES[$algorithm];
            $this->jwk = [
                'kty' => 'EC',
                'crv' => $curve,
                'x' => self::base64Url(str_pad($details['ec']['x'], $size, "\0", STR_PAD_LEFT)),
                'y' => self::base64Url(str_pad($details['ec']['y'], $size, "\0", STR_PAD_LEFT)),
            ];
        } else {
            $this->jwk = [
                'kty' => 'RSA',
                'n' => self::base64Url($details['rsa']['n']),
                'e' => self::base64Url($details['rsa']['e']),
            ];
        }
    }

    public static function base64Url(string $data): string
    {
        return rtrim(strtr(base64_encode($data), '+/', '-_'), '=');
    }

    /**
     * Calculated independently of the code under test.
     */
    public function getThumbprint(): string
    {
        $json = $this->jwk['kty'] === 'EC'
            ? '{"crv":"' . $this->jwk['crv'] . '","kty":"EC","x":"' . $this->jwk['x'] . '","y":"' . $this->jwk['y'] . '"}'
            : '{"e":"' . $this->jwk['e'] . '","kty":"RSA","n":"' . $this->jwk['n'] . '"}';

        return self::base64Url(hash('sha256', $json, true));
    }

    /**
     * @param non-empty-string $payload
     */
    public function sign(string $payload): string
    {
        $signer = match ($this->algorithm) {
            'ES256' => new Signer\Ecdsa\Sha256(),
            'ES384' => new Signer\Ecdsa\Sha384(),
            'ES512' => new Signer\Ecdsa\Sha512(),
            'RS384' => new Signer\Rsa\Sha384(),
            'RS512' => new Signer\Rsa\Sha512(),
            default => new Signer\Rsa\Sha256(),
        };

        return $signer->sign($payload, InMemory::plainText($this->pem));
    }

    /**
     * @param array<string, mixed> $claims Replace the default claims. Null removes one
     * @param array<string, mixed> $header Replace the default header. Null removes a member
     */
    public function createProof(string $method, string $uri, array $claims = [], array $header = []): string
    {
        $claims = array_merge([
            'jti' => bin2hex(random_bytes(12)),
            'htm' => $method,
            'htu' => $uri,
            'iat' => time(),
        ], $claims);

        $header = array_merge([
            'typ' => 'dpop+jwt',
            'alg' => $this->algorithm,
            'jwk' => $this->jwk,
        ], $header);

        $isSet = static fn (mixed $value): bool => $value !== null;

        return $this->createRawProof(
            json_encode(array_filter($header, $isSet), JSON_THROW_ON_ERROR),
            json_encode(array_filter($claims, $isSet), JSON_THROW_ON_ERROR)
        );
    }

    public function createRawProof(string $header, string $claims): string
    {
        $payload = self::base64Url($header) . '.' . self::base64Url($claims);

        return $payload . '.' . self::base64Url($this->sign($payload));
    }

    /**
     * @param array<string, mixed> $claims
     */
    public function createResourceProof(string $method, string $uri, string $accessToken, array $claims = []): string
    {
        return $this->createProof(
            $method,
            $uri,
            array_merge(['ath' => self::base64Url(hash('sha256', $accessToken, true))], $claims)
        );
    }
}
