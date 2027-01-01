<?php

/**
 * @author      Alex Bilbie <hello@alexbilbie.com>
 * @copyright   Copyright (c) Alex Bilbie
 * @license     http://mit-license.org/
 *
 * @link        https://github.com/thephpleague/oauth2-server
 */

declare(strict_types=1);

namespace League\OAuth2\Server\ClientAssertion;

use DateTimeImmutable;
use InvalidArgumentException;
use JsonException;
use League\OAuth2\Server\DPoP\Base64Url;
use League\OAuth2\Server\DPoP\JsonWebKey;
use League\OAuth2\Server\Entities\ClientAssertionEntityInterface;
use League\OAuth2\Server\Entities\ClientEntityInterface;
use League\OAuth2\Server\Repositories\ClientAssertionRepositoryInterface;
use Psr\Clock\ClockInterface;
use SensitiveParameter;

use function array_diff;
use function array_key_exists;
use function array_unique;
use function array_values;
use function ceil;
use function count;
use function explode;
use function hash;
use function in_array;
use function is_array;
use function is_float;
use function is_int;
use function is_string;
use function json_decode;
use function preg_match;
use function str_starts_with;
use function strlen;
use function strtolower;

use const JSON_THROW_ON_ERROR;

/**
 * Checks the JWTs that clients authenticate with (`private_key_jwt`).
 *
 * @see https://www.rfc-editor.org/rfc/rfc7523#section-3
 * @see https://www.rfc-editor.org/rfc/rfc10070#section-4
 */
final class ClientAssertionValidator
{
    /**
     * The only supported `client_assertion_type`
     */
    public const ASSERTION_TYPE = 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer';

    /**
     * Enough for a 4096-bit RSA signature and long identifiers. Checked before anything is parsed.
     */
    private const MAX_ASSERTION_LENGTH = 8192;

    private const MAX_JSON_DEPTH = 16;

    /**
     * How many keys are tried for one assertion. Clients with more keys have to send a `kid`.
     */
    private const MAX_SIGNATURE_CHECKS = 5;

    /**
     * How many seconds longer than an assertion is accepted its identifier is kept. An assertion can expire between
     * parse() and authenticate(), and the clock of the storage may be ahead of this one. Without a margin it could be
     * used again then.
     */
    private const STORAGE_MARGIN = 60;

    /**
     * @var list<string>
     */
    private array $algorithms;

    /**
     * @param string                             $issuer              The issuer identifier of the authorization server
     *                                                                (RFC 8414), which has to be the only audience of an
     *                                                                assertion. Not the URL of the token endpoint
     * @param ClientAssertionRepositoryInterface $assertionRepository Makes sure that every assertion is only used once
     * @param list<string>                       $algorithms          The accepted algorithms: ES256, ES384, ES512, RS256,
     *                                                                RS384 or RS512
     * @param int                                $maxLifetime         How many seconds ahead an assertion may expire
     * @param int                                $leeway              How many seconds the clock of a client may be off
     *
     * @throws InvalidArgumentException
     */
    public function __construct(
        private readonly string $issuer,
        private readonly ClientAssertionRepositoryInterface $assertionRepository,
        array $algorithms = ['ES256', 'RS256'],
        private readonly int $maxLifetime = 300,
        private readonly int $leeway = 60,
        private readonly ?ClockInterface $clock = null
    ) {
        if (preg_match('~\Ahttps?://[^/?#\s][^?#\s]*\z~', $issuer) !== 1) {
            throw new InvalidArgumentException('The issuer must be an http(s) URL without query and fragment');
        }

        if ($algorithms === [] || array_diff($algorithms, JsonWebKey::getSupportedAlgorithms()) !== []) {
            throw new InvalidArgumentException('The algorithms must be a non-empty list of supported algorithms');
        }

        if ($maxLifetime < 1 || $leeway < 0) {
            throw new InvalidArgumentException('The maximum lifetime must be positive, and the leeway cannot be negative');
        }

        $this->algorithms = array_values(array_unique($algorithms));
    }

    public function getIssuer(): string
    {
        return $this->issuer;
    }

    /**
     * The accepted algorithms, for metadata such as `token_endpoint_auth_signing_alg_values_supported`.
     *
     * @return list<string>
     */
    public function getAlgorithms(): array
    {
        return $this->algorithms;
    }

    /**
     * Read an assertion and check everything that does not depend on the client. {@see authenticate()} must follow.
     *
     * @internal
     *
     * @throws InvalidClientAssertionException
     */
    public function parse(
        #[SensitiveParameter]
        string $jwt
    ): ClientAssertion {
        if (
            strlen($jwt) > self::MAX_ASSERTION_LENGTH
            || preg_match('/\A[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\z/', $jwt) !== 1
        ) {
            throw new InvalidClientAssertionException('The client assertion is not a signed JWT, or it is too long');
        }

        [$encodedHeader, $encodedClaims, $encodedSignature] = explode('.', $jwt);
        $header = $this->decodeJson($encodedHeader);
        $algorithm = $header['alg'] ?? null;
        $keyId = $header['kid'] ?? null;

        $this->checkType($header);

        // No extension is supported, and an unknown critical one must not be ignored (RFC 7515, section 4.1.11)
        if (array_key_exists('crit', $header)) {
            throw new InvalidClientAssertionException('The client assertion has unsupported critical headers');
        }

        if (!is_string($algorithm) || !in_array($algorithm, $this->algorithms, true)) {
            throw new InvalidClientAssertionException('The algorithm of the client assertion is not accepted');
        }

        if ($keyId !== null && !is_string($keyId)) {
            throw new InvalidClientAssertionException('The `kid` of the client assertion must be a string');
        }

        $claims = $this->decodeJson($encodedClaims);
        $clientId = $claims['sub'] ?? null;
        $id = $claims['jti'] ?? null;

        // The characters of a client identifier, see RFC 6749, appendix A.1
        if (!is_string($clientId) || $clientId === '' || preg_match('/\A[\x20-\x7E]+\z/', $clientId) !== 1) {
            throw new InvalidClientAssertionException('The client assertion has no valid `sub`');
        }

        if (($claims['iss'] ?? null) !== $clientId) {
            throw new InvalidClientAssertionException('The `iss` and `sub` of the client assertion must be the client ID');
        }

        $this->checkAudience($claims['aud'] ?? null);
        $expiresAt = $this->checkTime($claims);

        if (!is_string($id) || $id === '') {
            throw new InvalidClientAssertionException('The client assertion has no valid `jti`');
        }

        return new ClientAssertion(
            $clientId,
            $id,
            $expiresAt,
            $algorithm,
            $keyId,
            $encodedHeader . '.' . $encodedClaims,
            Base64Url::decode($encodedSignature)
                ?? throw new InvalidClientAssertionException('The client assertion is malformed')
        );
    }

    /**
     * Verify that the client signed the assertion, and use the assertion up.
     *
     * @internal
     *
     * @param ClientEntityInterface $client The client with the identifier in the assertion
     *
     * @throws InvalidClientAssertionException
     */
    public function authenticate(ClientAssertion $assertion, ClientEntityInterface $client): void
    {
        $this->verify($assertion, $client);

        /** @var non-empty-string $assertionId */
        $assertionId = Base64Url::encode(
            // Scoped to the client, so that no client can use up the identifiers of another one. The hashes have a fixed
            // size, which keeps large values out of the storage and the two parts apart
            hash('sha256', hash('sha256', $assertion->clientId) . '.' . $assertion->id, true)
        );

        // Last, so that nobody else can use up an assertion, and a rejected one leaves nothing behind
        if ($this->assertionRepository->claimClientAssertion($assertionId, $assertion->expiresAt) === false) {
            throw new InvalidClientAssertionException('The client assertion has been used before');
        }
    }

    /**
     * Verify that the client signed the assertion, without protection against replay.
     *
     * @internal
     *
     * @throws InvalidClientAssertionException
     */
    public function verify(ClientAssertion $assertion, ClientEntityInterface $client): void
    {
        // A repository that ignores case, for example, may return another client than the one that was asked for
        if ($client->getIdentifier() !== $assertion->clientId) {
            throw new InvalidClientAssertionException('The client assertion was made for another client');
        }

        $keys = $client instanceof ClientAssertionEntityInterface ? $client->getClientAssertionKeys() : null;

        if ($keys === null) {
            throw new InvalidClientAssertionException('The client is not registered for client assertions');
        }

        if (!$this->isSignedWithOneOf($this->selectKeys($keys, $assertion), $assertion)) {
            throw new InvalidClientAssertionException('The signature of the client assertion is invalid');
        }
    }

    /**
     * Refuse JWTs that were made for something else. Those without an explicit type have to be accepted (RFC 10070,
     * section 4).
     *
     * @param array<array-key, mixed> $header
     *
     * @throws InvalidClientAssertionException
     */
    private function checkType(array $header): void
    {
        $type = array_key_exists('typ', $header) ? $header['typ'] : 'JWT';

        // Media types are case-insensitive, and may have the prefix (RFC 7515, section 4.1.9)
        if (
            !is_string($type)
            || preg_match('~\A(?:application/)?(?:jwt|client-authentication\+jwt)\z~', strtolower($type)) !== 1
        ) {
            throw new InvalidClientAssertionException('The JWT is not a client assertion according to its `typ`');
        }
    }

    /**
     * Only the issuer identifier, and nothing next to it. If other URLs of this server were accepted as well, a malicious
     * authorization server could name one of them in its metadata, get an assertion for it, and use that here.
     *
     * @throws InvalidClientAssertionException
     */
    private function checkAudience(mixed $audience): void
    {
        // An array with one element is another notation for the same value (RFC 7519, section 4.1.3)
        if ($audience !== $this->issuer && $audience !== [$this->issuer]) {
            throw new InvalidClientAssertionException(
                'The only `aud` of the client assertion must be the issuer identifier of this authorization server'
            );
        }
    }

    /**
     * @param array<array-key, mixed> $claims
     *
     * @throws InvalidClientAssertionException
     *
     * @return DateTimeImmutable Until when the identifier of the assertion has to be kept
     */
    private function checkTime(array $claims): DateTimeImmutable
    {
        $now = ($this->clock?->now() ?? new DateTimeImmutable())->getTimestamp();
        $expiry = $claims['exp'] ?? null;

        // A NumericDate can have a fraction (RFC 7519, section 2)
        if (!is_int($expiry) && !is_float($expiry)) {
            throw new InvalidClientAssertionException('The client assertion has no valid `exp`');
        }

        if ($expiry <= $now - $this->leeway) {
            throw new InvalidClientAssertionException('The client assertion has expired');
        }

        if ($expiry > $now + $this->maxLifetime + $this->leeway) {
            throw new InvalidClientAssertionException('The client assertion is valid for too long');
        }

        foreach (['nbf', 'iat'] as $name) {
            $time = array_key_exists($name, $claims) ? $claims[$name] : $now;

            if ((!is_int($time) && !is_float($time)) || $time > $now + $this->leeway) {
                throw new InvalidClientAssertionException('The client assertion is not valid yet');
            }
        }

        return (new DateTimeImmutable())->setTimestamp((int) ceil($expiry) + $this->leeway + self::STORAGE_MARGIN);
    }

    /**
     * Find the keys that may have signed the assertion.
     *
     * @param array<array-key, mixed> $keys
     *
     * @throws InvalidClientAssertionException
     *
     * @return list<array<array-key, mixed>>
     */
    private function selectKeys(array $keys, ClientAssertion $assertion): array
    {
        $keyType = str_starts_with($assertion->algorithm, 'ES') ? 'EC' : 'RSA';
        $withKeyId = [];
        $others = [];

        foreach ($keys as $key) {
            if (
                !is_array($key)
                || ($key['kty'] ?? null) !== $keyType
                || ($key['alg'] ?? $assertion->algorithm) !== $assertion->algorithm
                || ($key['use'] ?? 'sig') !== 'sig'
                || !in_array('verify', (array) ($key['key_ops'] ?? 'verify'), true)
            ) {
                continue;
            }

            $keyId = $key['kid'] ?? null;

            if ($assertion->keyId !== null && $keyId === $assertion->keyId) {
                $withKeyId[] = $key;
            } elseif ($assertion->keyId === null || $keyId === null) {
                $others[] = $key;
            }
        }

        $selected = $withKeyId !== [] ? $withKeyId : $others;

        // Trying only some of them would fail for reasons that nobody could understand
        if (count($selected) > self::MAX_SIGNATURE_CHECKS) {
            throw new InvalidClientAssertionException('The client assertion needs a `kid` that identifies the key');
        }

        return $selected;
    }

    /**
     * @param list<array<array-key, mixed>> $keys
     */
    private function isSignedWithOneOf(array $keys, ClientAssertion $assertion): bool
    {
        foreach ($keys as $jwk) {
            try {
                $key = JsonWebKey::fromArray($jwk, $assertion->algorithm);
            } catch (InvalidArgumentException) {
                // One unusable key must not lock the client out
                continue;
            }

            if ($key->verify($assertion->signedData, $assertion->signature)) {
                return true;
            }
        }

        return false;
    }

    /**
     * @throws InvalidClientAssertionException
     *
     * @return array<array-key, mixed>
     */
    private function decodeJson(string $encoded): array
    {
        try {
            $value = json_decode(Base64Url::decode($encoded) ?? '', true, self::MAX_JSON_DEPTH, JSON_THROW_ON_ERROR);
        } catch (JsonException) {
            $value = null;
        }

        return is_array($value) ? $value : throw new InvalidClientAssertionException('The client assertion is malformed');
    }
}
