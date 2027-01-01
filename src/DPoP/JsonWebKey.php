<?php

/**
 * @author      Alex Bilbie <hello@alexbilbie.com>
 * @copyright   Copyright (c) Alex Bilbie
 * @license     http://mit-license.org/
 *
 * @link        https://github.com/thephpleague/oauth2-server
 */

declare(strict_types=1);

namespace League\OAuth2\Server\DPoP;

use InvalidArgumentException;
use OpenSSLAsymmetricKey;

use function array_key_exists;
use function array_keys;
use function base64_encode;
use function chr;
use function chunk_split;
use function hash;
use function is_array;
use function is_string;
use function json_encode;
use function ltrim;
use function openssl_error_string;
use function openssl_pkey_get_details;
use function openssl_pkey_get_public;
use function openssl_verify;
use function ord;
use function pack;
use function preg_match;
use function str_pad;
use function strlen;
use function substr;

use const JSON_THROW_ON_ERROR;
use const OPENSSL_ALGO_SHA256;
use const OPENSSL_ALGO_SHA384;
use const OPENSSL_ALGO_SHA512;
use const STR_PAD_LEFT;

/**
 * The public key in the `jwk` header of a DPoP proof, for use with one signature algorithm.
 *
 * @see https://www.rfc-editor.org/rfc/rfc7517
 * @see https://www.rfc-editor.org/rfc/rfc7518#section-6
 *
 * @internal
 */
final class JsonWebKey
{
    private const ELLIPTIC_CURVES = [
        'ES256' => [
            'crv' => 'P-256',
            'size' => 32,
            'hash' => OPENSSL_ALGO_SHA256,
            'name' => 'prime256v1',
            'oid' => "\x06\x08\x2A\x86\x48\xCE\x3D\x03\x01\x07",
        ],
        'ES384' => [
            'crv' => 'P-384',
            'size' => 48,
            'hash' => OPENSSL_ALGO_SHA384,
            'name' => 'secp384r1',
            'oid' => "\x06\x05\x2B\x81\x04\x00\x22",
        ],
        'ES512' => [
            'crv' => 'P-521',
            'size' => 66,
            'hash' => OPENSSL_ALGO_SHA512,
            'name' => 'secp521r1',
            'oid' => "\x06\x05\x2B\x81\x04\x00\x23",
        ],
    ];

    private const RSA_HASHES = [
        'RS256' => OPENSSL_ALGO_SHA256,
        'RS384' => OPENSSL_ALGO_SHA384,
        'RS512' => OPENSSL_ALGO_SHA512,
    ];

    /**
     * RFC 7518, section 3.3 requires 2048 bits. The maximum limits the work an anonymous request can cause.
     */
    private const RSA_MIN_BYTES = 256;
    private const RSA_MAX_BYTES = 512;

    /**
     * 65537, which practically every RSA key has. A large exponent makes the verification slow.
     */
    private const RSA_EXPONENT = 'AQAB';

    private const OID_EC_PUBLIC_KEY = "\x06\x07\x2A\x86\x48\xCE\x3D\x02\x01";
    private const OID_RSA_ENCRYPTION = "\x06\x09\x2A\x86\x48\x86\xF7\x0D\x01\x01\x01";

    /**
     * The members of private and symmetric keys (RFC 7518, sections 6.2.2, 6.3.2 and 6.4)
     */
    private const SECRET_MEMBERS = ['d', 'p', 'q', 'dp', 'dq', 'qi', 'oth', 'k'];

    /**
     * @param non-empty-string $thumbprint
     */
    private function __construct(
        private readonly OpenSSLAsymmetricKey $key,
        private readonly string $algorithm,
        private readonly int $signatureLength,
        private readonly string $thumbprint
    ) {
    }

    /**
     * @return list<non-empty-string>
     */
    public static function getSupportedAlgorithms(): array
    {
        return [...array_keys(self::ELLIPTIC_CURVES), ...array_keys(self::RSA_HASHES)];
    }

    /**
     * Whether the value has the form of a SHA-256 JWK thumbprint: 32 bytes in canonical base64url.
     *
     * @phpstan-assert-if-true =non-empty-string $value
     */
    public static function isThumbprint(string $value): bool
    {
        return preg_match('/\A[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]\z/', $value) === 1;
    }

    /**
     * @param array<array-key, mixed> $jwk
     * @param string                  $algorithm One of {@see getSupportedAlgorithms()}
     *
     * @throws InvalidArgumentException If the key is invalid, private, or cannot be used with the algorithm
     */
    public static function fromArray(array $jwk, string $algorithm): self
    {
        foreach (self::SECRET_MEMBERS as $name) {
            if (array_key_exists($name, $jwk)) {
                throw new InvalidArgumentException('The key must not contain private members');
            }
        }

        return array_key_exists($algorithm, self::ELLIPTIC_CURVES)
            ? self::fromEllipticCurve($jwk, $algorithm)
            : self::fromRsa($jwk, $algorithm);
    }

    /**
     * Get the base64url-encoded SHA-256 JWK thumbprint (RFC 7638), which is the `jkt` of RFC 9449.
     *
     * @return non-empty-string
     */
    public function getThumbprint(): string
    {
        return $this->thumbprint;
    }

    /**
     * Verify a JWS signature (RFC 7518, sections 3.3 and 3.4).
     */
    public function verify(string $payload, string $signature): bool
    {
        if (strlen($signature) !== $this->signatureLength) {
            return false;
        }

        $curve = self::ELLIPTIC_CURVES[$this->algorithm] ?? null;

        if ($curve !== null) {
            // JWS concatenates the two integers, OpenSSL expects them as an ASN.1 sequence
            $signature = self::der("\x30", self::derInteger(substr($signature, 0, $curve['size']))
                . self::derInteger(substr($signature, $curve['size'])));
        }

        $result = openssl_verify(
            $payload,
            $signature,
            $this->key,
            $curve['hash'] ?? self::RSA_HASHES[$this->algorithm]
        );
        self::clearOpenSslErrors();

        return $result === 1;
    }

    /**
     * @param array<array-key, mixed> $jwk
     */
    private static function fromEllipticCurve(array $jwk, string $algorithm): self
    {
        $curve = self::ELLIPTIC_CURVES[$algorithm];

        if (($jwk['kty'] ?? null) !== 'EC' || ($jwk['crv'] ?? null) !== $curve['crv']) {
            throw new InvalidArgumentException('The key cannot be used with the algorithm');
        }

        // Coordinates always have the full length, including leading zeros (RFC 7518, section 6.2.1.2)
        $x = self::decodeMember($jwk, 'x');
        $y = self::decodeMember($jwk, 'y');

        if (strlen($x) !== $curve['size'] || strlen($y) !== $curve['size']) {
            throw new InvalidArgumentException('The coordinates of the key have the wrong length');
        }

        // OpenSSL refuses points that are not on the curve
        $key = self::createPublicKey(self::der("\x30", self::OID_EC_PUBLIC_KEY . $curve['oid']), "\x04" . $x . $y);
        $details = openssl_pkey_get_details($key);

        if (
            !is_array($details)
            || ($details['ec']['curve_name'] ?? null) !== $curve['name']
            || str_pad($details['ec']['x'] ?? '', $curve['size'], "\0", STR_PAD_LEFT) !== $x
            || str_pad($details['ec']['y'] ?? '', $curve['size'], "\0", STR_PAD_LEFT) !== $y
        ) {
            throw new InvalidArgumentException('The key is invalid');
        }

        return new self($key, $algorithm, 2 * $curve['size'], self::calculateThumbprint([
            'crv' => $curve['crv'],
            'kty' => 'EC',
            'x' => $jwk['x'],
            'y' => $jwk['y'],
        ]));
    }

    /**
     * @param array<array-key, mixed> $jwk
     */
    private static function fromRsa(array $jwk, string $algorithm): self
    {
        if (($jwk['kty'] ?? null) !== 'RSA') {
            throw new InvalidArgumentException('The key cannot be used with the algorithm');
        }

        if (($jwk['e'] ?? null) !== self::RSA_EXPONENT) {
            throw new InvalidArgumentException('The public exponent of the key must be 65537');
        }

        $modulus = self::decodeMember($jwk, 'n');
        $length = strlen($modulus);

        if (
            $length < self::RSA_MIN_BYTES
            || $length > self::RSA_MAX_BYTES
            // A modulus with leading zeros is not in its shortest form (RFC 7518, section 6.3.1.1), and would give
            // the same key another thumbprint
            || $modulus[0] === "\0"
            || ($length === self::RSA_MIN_BYTES && ord($modulus[0]) < 0x80)
        ) {
            throw new InvalidArgumentException('The key must have between 2048 and 4096 bits');
        }

        $key = self::createPublicKey(
            self::der("\x30", self::OID_RSA_ENCRYPTION . "\x05\x00"),
            self::der("\x30", self::derInteger($modulus) . self::derInteger("\x01\x00\x01"))
        );

        return new self($key, $algorithm, $length, self::calculateThumbprint([
            'e' => self::RSA_EXPONENT,
            'kty' => 'RSA',
            'n' => $jwk['n'],
        ]));
    }

    /**
     * @param array<array-key, mixed> $jwk
     */
    private static function decodeMember(array $jwk, string $name): string
    {
        $value = $jwk[$name] ?? null;

        return (is_string($value) ? Base64Url::decode($value) : null)
            ?? throw new InvalidArgumentException('The key has a missing or malformed member');
    }

    /**
     * @param array<string, mixed> $members The required members, in lexicographic order (RFC 7638, section 3)
     *
     * @return non-empty-string
     */
    private static function calculateThumbprint(array $members): string
    {
        // All values have been checked to be plain ASCII, so there is nothing to escape
        /** @var non-empty-string $thumbprint */
        $thumbprint = Base64Url::encode(hash('sha256', json_encode($members, JSON_THROW_ON_ERROR), true));

        return $thumbprint;
    }

    /**
     * Create the key from a SubjectPublicKeyInfo structure (RFC 5280, section 4.1).
     */
    private static function createPublicKey(string $algorithmIdentifier, string $publicKey): OpenSSLAsymmetricKey
    {
        $der = self::der("\x30", $algorithmIdentifier . self::der("\x03", "\0" . $publicKey));

        $key = openssl_pkey_get_public(
            "-----BEGIN PUBLIC KEY-----\n" . chunk_split(base64_encode($der), 64, "\n") . "-----END PUBLIC KEY-----\n"
        );
        self::clearOpenSslErrors();

        return $key === false ? throw new InvalidArgumentException('The key is invalid') : $key;
    }

    private static function derInteger(string $bytes): string
    {
        $bytes = ltrim($bytes, "\0");

        // The first bit is the sign
        return self::der("\x02", $bytes === '' || ord($bytes[0]) >= 0x80 ? "\0" . $bytes : $bytes);
    }

    private static function der(string $tag, string $contents): string
    {
        $length = strlen($contents);

        if ($length < 0x80) {
            return $tag . chr($length) . $contents;
        }

        $lengthBytes = ltrim(pack('N', $length), "\0");

        return $tag . chr(0x80 | strlen($lengthBytes)) . $lengthBytes . $contents;
    }

    /**
     * Errors stay in a queue, where unrelated code may find them and take them for its own.
     */
    private static function clearOpenSslErrors(): void
    {
        while (openssl_error_string() !== false) {
            continue;
        }
    }
}
