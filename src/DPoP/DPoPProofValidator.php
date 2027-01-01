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

use DateTimeImmutable;
use InvalidArgumentException;
use JsonException;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\Repositories\DPoPNonceRepositoryInterface;
use League\OAuth2\Server\Repositories\DPoPProofRepositoryInterface;
use League\Uri\Contracts\UriException;
use League\Uri\Uri;
use LogicException;
use Psr\Clock\ClockInterface;
use Psr\Http\Message\ServerRequestInterface;
use SensitiveParameter;

use function array_diff;
use function array_key_exists;
use function array_unique;
use function array_values;
use function ceil;
use function count;
use function explode;
use function hash;
use function hash_equals;
use function in_array;
use function is_array;
use function is_float;
use function is_int;
use function is_string;
use function json_decode;
use function preg_match;
use function rtrim;
use function str_starts_with;
use function stripos;
use function strlen;
use function strtolower;

use const JSON_THROW_ON_ERROR;

/**
 * Checks the DPoP proofs that clients send to an authorization server or a resource server.
 *
 * @see https://www.rfc-editor.org/rfc/rfc9449#section-4.3
 */
final class DPoPProofValidator
{
    /**
     * Enough for a 4096-bit RSA key and signature with a long URI. Checked before anything is parsed.
     */
    private const MAX_PROOF_LENGTH = 8192;

    private const MAX_JSON_DEPTH = 16;

    /**
     * How many seconds longer than a proof is accepted its identifier is kept. A proof can expire between check() and
     * claim(), and the clock of the storage may be ahead of this one. Without a margin it could be used again then.
     */
    private const STORAGE_MARGIN = 60;

    private ?string $publicBaseUri = null;

    /**
     * @var list<string>
     */
    private array $algorithms;

    /**
     * @param DPoPProofRepositoryInterface      $proofRepository Makes sure that every proof is only used once
     * @param string|null                       $publicBaseUri   How clients reach this server, for example
     *                                                           `https://api.example.com`. The path of the request is
     *                                                           added to it, so only include a path if a proxy removes it
     *                                                           from the request. With null the URI of the request is
     *                                                           used. Only do that if nothing but your own host names
     *                                                           can get there: a URI from an unchecked `Host` or
     *                                                           `X-Forwarded-Host` header lets someone replay a proof
     *                                                           that was made for their server
     * @param list<string>                      $algorithms      The accepted algorithms: ES256, ES384, ES512, RS256,
     *                                                           RS384 or RS512
     * @param DPoPNonceRepositoryInterface|null $nonceRepository Requires every proof to have a nonce of this server
     * @param int                               $maxAge          How many seconds after its creation a proof is accepted
     * @param int                               $leeway          How many seconds the clock of a client may be ahead
     *
     * @throws InvalidArgumentException
     */
    public function __construct(
        private readonly DPoPProofRepositoryInterface $proofRepository,
        ?string $publicBaseUri,
        array $algorithms = ['ES256'],
        private readonly ?DPoPNonceRepositoryInterface $nonceRepository = null,
        private readonly int $maxAge = 300,
        private readonly int $leeway = 60,
        private readonly ?ClockInterface $clock = null
    ) {
        if ($publicBaseUri !== null) {
            if (self::normalizeUri($publicBaseUri) === null || preg_match('/[?#]/', $publicBaseUri) === 1) {
                throw new InvalidArgumentException('The public base URI must be an http(s) URI without query and fragment');
            }

            $this->publicBaseUri = rtrim($publicBaseUri, '/');
        }

        if ($algorithms === [] || array_diff($algorithms, JsonWebKey::getSupportedAlgorithms()) !== []) {
            throw new InvalidArgumentException('The algorithms must be a non-empty list of supported algorithms');
        }

        if ($maxAge < 1 || $leeway < 0) {
            throw new InvalidArgumentException('The maximum age must be positive, and the leeway cannot be negative');
        }

        $this->algorithms = array_values(array_unique($algorithms));
    }

    /**
     * The accepted algorithms, for the `dpop_signing_alg_values_supported` metadata.
     *
     * @return list<string>
     */
    public function getAlgorithms(): array
    {
        return $this->algorithms;
    }

    /**
     * The nonce that clients should use next, for the `DPoP-Nonce` header. Null if nonces are not used.
     *
     * @throws LogicException If the repository returns a value that cannot be used as a nonce
     *
     * @return non-empty-string|null
     */
    public function getNonce(): ?string
    {
        $nonce = $this->nonceRepository?->getNonce();

        if ($nonce !== null && !self::isNonce($nonce)) {
            throw new LogicException('The DPoP nonce contains characters that are not allowed');
        }

        return $nonce;
    }

    /**
     * Check the DPoP proof of a request, and make sure that it cannot be used again.
     *
     * A proof says nothing about the rights of the client. The caller has to compare the key thumbprint with the one
     * that the access token, refresh token or authorization code is bound to.
     *
     * @param string|null        $accessToken The access token in the request, which the proof then must be made for
     * @param DPoPChallenge|null $challenge   Only for resource servers: sent along with an error, which then has the
     *                                        status code 401 instead of 400
     *
     * @throws OAuthServerException
     */
    public function validate(
        ServerRequestInterface $request,
        #[SensitiveParameter]
        ?string $accessToken = null,
        ?DPoPChallenge $challenge = null
    ): DPoPProof {
        $proof = $this->check($request, $accessToken, $challenge);
        $this->claim($proof, $challenge);

        return $proof;
    }

    /**
     * Check the DPoP proof of a request without protection against replay. {@see claim()} must follow before the
     * request is granted.
     *
     * @throws OAuthServerException
     */
    public function check(
        ServerRequestInterface $request,
        #[SensitiveParameter]
        ?string $accessToken = null,
        ?DPoPChallenge $challenge = null
    ): DPoPProof {
        try {
            [$key, $claims] = $this->parseProof($request->getHeader('DPoP'));
            $this->checkRequest($claims, $request, $accessToken);
            $expiresAt = $this->checkAge($claims['iat'] ?? null);
            $id = $claims['jti'] ?? null;

            if (!is_string($id) || $id === '') {
                throw new InvalidArgumentException('The DPoP proof has no valid `jti`');
            }
        } catch (InvalidArgumentException $exception) {
            throw OAuthServerException::invalidDPoPProof($exception->getMessage(), $challenge, $exception);
        }

        /** @var non-empty-string $proofId */
        $proofId = Base64Url::encode(
            // Scoped to the key, so that no client can use up the identifiers of another one. The hash keeps large
            // values out of the storage (RFC 9449, section 11.1)
            hash('sha256', $key->getThumbprint() . '.' . $id, true)
        );

        return new DPoPProof($proofId, $key->getThumbprint(), $expiresAt, $this->checkNonce($claims, $challenge));
    }

    /**
     * Use up a proof that has been checked.
     *
     * @throws OAuthServerException If the proof has been used before
     */
    public function claim(DPoPProof $proof, ?DPoPChallenge $challenge = null): void
    {
        if ($this->proofRepository->claimProof($proof->id, $proof->expiresAt) === false) {
            throw OAuthServerException::invalidDPoPProof('The DPoP proof has been used before', $challenge);
        }
    }

    /**
     * Parse the JWT and verify its signature with the key it contains.
     *
     * @param string[] $headers
     *
     * @throws InvalidArgumentException
     *
     * @return array{JsonWebKey, array<array-key, mixed>}
     */
    private function parseProof(array $headers): array
    {
        if (count($headers) !== 1) {
            throw new InvalidArgumentException('The request must have exactly one `DPoP` header');
        }

        $jwt = array_values($headers)[0];

        if (
            strlen($jwt) > self::MAX_PROOF_LENGTH
            || preg_match('/\A[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\z/', $jwt) !== 1
        ) {
            throw new InvalidArgumentException('The DPoP proof is not a signed JWT, or it is too long');
        }

        [$encodedHeader, $encodedClaims, $encodedSignature] = explode('.', $jwt);
        $header = $this->decodeJson($encodedHeader);
        $type = $header['typ'] ?? null;
        $algorithm = $header['alg'] ?? null;
        $jwk = $header['jwk'] ?? null;

        // Media types are case-insensitive, and may have the prefix (RFC 7515, section 4.1.9)
        if (!is_string($type) || !in_array(strtolower($type), ['dpop+jwt', 'application/dpop+jwt'], true)) {
            throw new InvalidArgumentException('The DPoP proof does not have the type dpop+jwt');
        }

        // No extension is supported, and an unknown critical one must not be ignored (RFC 7515, section 4.1.11)
        if (array_key_exists('crit', $header)) {
            throw new InvalidArgumentException('The DPoP proof has unsupported critical headers');
        }

        if (!is_string($algorithm) || !in_array($algorithm, $this->algorithms, true)) {
            throw new InvalidArgumentException('The algorithm of the DPoP proof is not accepted');
        }

        if (!is_array($jwk)) {
            throw new InvalidArgumentException('The DPoP proof does not contain a public key');
        }

        $claims = $this->decodeJson($encodedClaims);
        $signature = Base64Url::decode($encodedSignature);
        $key = JsonWebKey::fromArray($jwk, $algorithm);

        if ($signature === null || !$key->verify($encodedHeader . '.' . $encodedClaims, $signature)) {
            throw new InvalidArgumentException('The signature of the DPoP proof is invalid');
        }

        return [$key, $claims];
    }

    /**
     * @throws InvalidArgumentException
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

        return is_array($value) ? $value : throw new InvalidArgumentException('The DPoP proof is malformed');
    }

    /**
     * @param array<array-key, mixed> $claims
     *
     * @throws InvalidArgumentException
     */
    private function checkRequest(
        array $claims,
        ServerRequestInterface $request,
        #[SensitiveParameter]
        ?string $accessToken
    ): void {
        if (($claims['htm'] ?? null) !== $request->getMethod()) {
            throw new InvalidArgumentException('The DPoP proof was made for another HTTP method');
        }

        $uri = is_string($claims['htu'] ?? null) ? self::normalizeUri($claims['htu']) : null;

        if ($uri === null || $uri !== self::normalizeUri($this->getTargetUri($request))) {
            throw new InvalidArgumentException('The DPoP proof was made for another URI');
        }

        if ($accessToken !== null) {
            $hash = $claims['ath'] ?? null;

            if (!is_string($hash) || !hash_equals(Base64Url::encode(hash('sha256', $accessToken, true)), $hash)) {
                throw new InvalidArgumentException('The DPoP proof was not made for the access token');
            }
        }
    }

    /**
     * @throws InvalidArgumentException
     *
     * @return DateTimeImmutable Until when the identifier of the proof has to be kept
     */
    private function checkAge(mixed $issuedAt): DateTimeImmutable
    {
        // A NumericDate can have a fraction (RFC 7519, section 2)
        if (!is_int($issuedAt) && !is_float($issuedAt)) {
            throw new InvalidArgumentException('The DPoP proof has no valid `iat`');
        }

        $now = ($this->clock?->now() ?? new DateTimeImmutable())->getTimestamp();

        if ($issuedAt < $now - $this->maxAge) {
            throw new InvalidArgumentException('The DPoP proof is too old');
        }

        if ($issuedAt > $now + $this->leeway) {
            throw new InvalidArgumentException('The DPoP proof was created in the future');
        }

        // The last second in which the proof is accepted has to be over
        return (new DateTimeImmutable())->setTimestamp((int) ceil($issuedAt) + $this->maxAge + 1 + self::STORAGE_MARGIN);
    }

    /**
     * Once the server uses nonces, a proof without one is never accepted (RFC 9449, section 11.3).
     *
     * @param array<array-key, mixed> $claims
     *
     * @throws OAuthServerException
     *
     * @return non-empty-string|null
     */
    private function checkNonce(array $claims, ?DPoPChallenge $challenge): ?string
    {
        if ($this->nonceRepository === null) {
            return null;
        }

        $nonce = $claims['nonce'] ?? null;

        if (is_string($nonce) && self::isNonce($nonce) && $this->nonceRepository->isNonceValid($nonce)) {
            return $nonce;
        }

        throw OAuthServerException::useDPoPNonce(
            $this->getNonce() ?? throw new LogicException('The DPoP nonce is missing'),
            $challenge
        );
    }

    private function getTargetUri(ServerRequestInterface $request): string
    {
        $uri = $request->getUri();

        if ($this->publicBaseUri === null) {
            return (string) $uri->withUserInfo('')->withQuery('')->withFragment('');
        }

        $path = $uri->getPath();

        return $this->publicBaseUri . ($path === '' || str_starts_with($path, '/') ? '' : '/') . $path;
    }

    /**
     * RFC 9449 recommends the syntax-based and scheme-based normalization of RFC 3986, sections 6.2.2 and 6.2.3.
     *
     * @return string|null A value to compare the URI without query and fragment with others, or null if it is not a valid
     *                     http(s) URI
     */
    private static function normalizeUri(string $uri): ?string
    {
        // The URI library encodes invalid characters instead of rejecting them
        $pattern = '~\A(https?://)([a-z0-9._-]+|\[[0-9a-f:.]+\])((?::[0-9]{0,5})?'
            . '(?:/(?:[a-z0-9\-._\~!$&\'()*+,;=:@/]|%[0-9a-f]{2})*+)?)'
            . '(?:\?(?:[a-z0-9\-._\~!$&\'()*+,;=:@/?]|%[0-9a-f]{2})*+)?'
            . '(?:#(?:[a-z0-9\-._\~!$&\'()*+,;=:@/?]|%[0-9a-f]{2})*+)?\z~i';

        if (preg_match($pattern, $uri, $matches) !== 1) {
            return null;
        }

        [, $scheme, $host, $rest] = $matches;
        $prefix = '';

        // For an internationalized host name in its ASCII form the library needs the intl extension. All there is to
        // normalize is the case, so it does not get to see the name
        if (stripos($host, 'xn--') !== false) {
            $prefix = strtolower($host) . ' ';
            $host = 'host';
        }

        try {
            return $prefix . Uri::new($scheme . $host . $rest)->normalize()->toString();
        } catch (UriException) {
            return null;
        }
    }

    /**
     * RFC 9449, section 8.1
     *
     * @phpstan-assert-if-true =non-empty-string $value
     */
    private static function isNonce(string $value): bool
    {
        return preg_match('/\A[\x21\x23-\x5B\x5D-\x7E]+\z/', $value) === 1;
    }
}
