<?php

/**
 * @author      Alex Bilbie <hello@alexbilbie.com>
 * @copyright   Copyright (c) Alex Bilbie
 * @license     http://mit-license.org/
 *
 * @link        https://github.com/thephpleague/oauth2-server
 */

declare(strict_types=1);

namespace League\OAuth2\Server;

use Lcobucci\JWT\Signer;
use Lcobucci\JWT\Signer\Ecdsa;
use Lcobucci\JWT\Signer\Key;
use Lcobucci\JWT\Signer\Key\InMemory;
use Lcobucci\JWT\Signer\Rsa;
use LogicException;
use OpenSSLAsymmetricKey;
use RuntimeException;
use SensitiveParameter;
use WeakMap;

use function hash;
use function openssl_pkey_get_details;
use function openssl_pkey_get_private;
use function openssl_pkey_get_public;
use function sprintf;
use function str_contains;

/**
 * A configured key, together with the one algorithm that it signs or verifies JWTs with.
 *
 * The key alone decides the algorithm (RFC 7518, sections 3.3 and 3.4). The "alg" header of a received token must
 * never be used to choose it, only be compared with it, because the sender of the token controls that header.
 *
 * @internal
 */
final class JwtKey
{
    private const MINIMUM_RSA_KEY_LENGTH = 2048;

    /**
     * The algorithms that were already determined, with a fingerprint of the key contents they belong to. Parsing a key
     * can take longer than verifying a signature, and the same key object is used several times per request.
     *
     * @var WeakMap<CryptKeyInterface, array{string, Signer}>|null
     */
    private static ?WeakMap $signers = null;

    private function __construct(public readonly Signer $signer, public readonly Key $key)
    {
    }

    /**
     * @throws LogicException   If the key is not a private key that is supported
     * @throws RuntimeException If the key is empty
     */
    public static function forSigning(
        #[SensitiveParameter]
        CryptKeyInterface $privateKey
    ): self {
        return self::fromCryptKey($privateKey, true);
    }

    /**
     * @throws LogicException   If the key is not a public key that is supported
     * @throws RuntimeException If the key is empty
     */
    public static function forVerification(CryptKeyInterface $publicKey): self
    {
        return self::fromCryptKey($publicKey, false);
    }

    /**
     * Fail early if JWTs can't be signed with the key.
     *
     * @throws LogicException
     */
    public static function assertCanSign(
        #[SensitiveParameter]
        CryptKeyInterface $privateKey
    ): void {
        if (self::isPem($privateKey)) {
            self::forSigning($privateKey);
        }
    }

    /**
     * Fail early if JWTs can't be verified with the key.
     *
     * @throws LogicException
     */
    public static function assertCanVerify(CryptKeyInterface $publicKey): void
    {
        if (self::isPem($publicKey)) {
            self::forVerification($publicKey);
        }
    }

    /**
     * A custom CryptKeyInterface can stand for a key that only the application can use, for example one that never
     * leaves a key management service, together with an access token entity that signs in its own way. Such a key can't
     * be checked up front. If it does reach this class, it is refused.
     */
    private static function isPem(
        #[SensitiveParameter]
        CryptKeyInterface $cryptKey
    ): bool {
        return str_contains($cryptKey->getKeyContents(), '-----BEGIN ');
    }

    private static function fromCryptKey(
        #[SensitiveParameter]
        CryptKeyInterface $cryptKey,
        bool $private
    ): self {
        // Read once, so that the algorithm belongs to the contents that are used
        $contents = $cryptKey->getKeyContents();
        $passPhrase = $cryptKey->getPassPhrase() ?? '';
        $name = $private ? 'Private key' : 'Public key';

        if ($contents === '') {
            throw new RuntimeException($name . ' is empty');
        }

        if (!$private) {
            $contents = PublicKeyPem::fromContents($contents);

            if ($contents === '') {
                throw new LogicException($name . ' could not be read');
            }
        }

        if (self::$signers === null) {
            /** @var WeakMap<CryptKeyInterface, array{string, Signer}> $signers */
            $signers = new WeakMap();
            self::$signers = $signers;
        }

        // The contents of a custom key may change, and a private key is not a public key
        $fingerprint = hash('sha256', $name . $contents);
        [$knownFingerprint, $signer] = self::$signers[$cryptKey] ?? [null, null];

        if ($signer === null || $knownFingerprint !== $fingerprint) {
            $signer = self::createSigner(
                $private ? openssl_pkey_get_private($contents, $passPhrase) : openssl_pkey_get_public($contents),
                $name
            );

            self::$signers[$cryptKey] = [$fingerprint, $signer];
        }

        return new self($signer, InMemory::plainText($contents, $passPhrase));
    }

    private static function createSigner(OpenSSLAsymmetricKey|false $key, string $name): Signer
    {
        $details = $key === false ? false : openssl_pkey_get_details($key);

        if ($details === false) {
            throw new LogicException($name . ' could not be read');
        }

        if ($details['type'] === OPENSSL_KEYTYPE_RSA) {
            if ($details['bits'] < self::MINIMUM_RSA_KEY_LENGTH) {
                throw new LogicException(sprintf(
                    '%s is too short, RSA keys need at least %d bits',
                    $name,
                    self::MINIMUM_RSA_KEY_LENGTH
                ));
            }

            return new Rsa\Sha256();
        }

        // lcobucci/jwt only looks at the length of the key, and would accept any other curve of 256 bits for ES256
        $curve = $details['type'] === OPENSSL_KEYTYPE_EC ? $details['ec']['curve_name'] ?? null : null;

        return match ($curve) {
            'prime256v1' => new Ecdsa\Sha256(),
            'secp384r1' => new Ecdsa\Sha384(),
            'secp521r1' => new Ecdsa\Sha512(),
            default => throw new LogicException(
                $name . ' is not supported, use an RSA key or an EC key with the curve P-256, P-384 or P-521'
            ),
        };
    }
}
