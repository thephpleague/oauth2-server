<?php

/**
 * @author      Alex Bilbie <hello@alexbilbie.com>
 * @copyright   Copyright (c) Alex Bilbie
 * @license     http://mit-license.org/
 *
 * @link        https://github.com/thephpleague/oauth2-server
 */

declare(strict_types=1);

namespace League\OAuth2\Server\TokenExchange;

use DateInterval;
use DateTimeImmutable;
use InvalidArgumentException;
use Lcobucci\JWT\Encoding\JoseEncoder;
use Lcobucci\JWT\Exception as JwtException;
use Lcobucci\JWT\Signer\Key\InMemory;
use Lcobucci\JWT\Signer\Rsa\Sha256;
use Lcobucci\JWT\Token\DataSet;
use Lcobucci\JWT\Token\Parser;
use Lcobucci\JWT\UnencryptedToken;
use Lcobucci\JWT\Validation\Constraint\SignedWith;
use Lcobucci\JWT\Validation\Validator;
use League\OAuth2\Server\CryptKey;
use League\OAuth2\Server\CryptKeyInterface;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\Repositories\AccessTokenRepositoryInterface;
use LogicException;
use Psr\Http\Message\ServerRequestInterface;
use RuntimeException;
use SensitiveParameter;
use TypeError;

use function array_filter;
use function array_values;
use function explode;
use function in_array;
use function is_array;
use function is_string;
use function strlen;
use function strtolower;

/**
 * Validates access tokens issued by this authorization server, for
 * TokenType::ACCESS_TOKEN.
 *
 * It accepts the JWTs of AccessTokenTrait, and JWTs in the format of RFC 9068.
 * Refresh tokens, ID tokens and other JWTs signed with the same key are
 * rejected.
 *
 * Whoever has the private key is taken for this server. If several issuers, for
 * example the tenants of one installation, share a key pair, their tokens can be
 * exchanged for each other, although the same user identifier may stand for
 * different people. Give every issuer its own key pair, or at least set the
 * expected issuer.
 */
class IssuedAccessTokenValidator implements TokenValidatorInterface
{
    /**
     * Tokens are decoded before their signature can be verified
     */
    private const MAX_TOKEN_LENGTH = 65536;

    private SignedWith $signatureConstraint;

    private DateInterval $leeway;

    /**
     * @param CryptKeyInterface|string $publicKey The RSA public key that belongs to the private key of the server
     * @param DateInterval|null        $leeway    The tolerated difference between the clocks of several servers, for
     *                                            tokens that are not valid yet. Expired tokens are never accepted
     * @param string|null              $issuer    The only accepted value of the `iss` claim. Tokens without the claim are
     *                                            then rejected too, and AccessTokenTrait does not set it. By default the
     *                                            claim is not checked
     */
    public function __construct(
        private AccessTokenRepositoryInterface $accessTokenRepository,
        CryptKeyInterface|string $publicKey,
        ?DateInterval $leeway = null,
        private ?string $issuer = null
    ) {
        if ($publicKey instanceof CryptKeyInterface === false) {
            $publicKey = new CryptKey($publicKey);
        }

        $publicKeyContents = $publicKey->getKeyContents();

        if ($publicKeyContents === '') {
            throw new RuntimeException('Public key is empty');
        }

        // Pins RS256: a token with any other "alg" header, including "none", is rejected
        $this->signatureConstraint = new SignedWith(
            new Sha256(),
            InMemory::plainText($publicKeyContents, $publicKey->getPassPhrase() ?? '')
        );

        $this->leeway = $leeway ?? new DateInterval('PT0S');

        $now = new DateTimeImmutable();

        // The "invert" property does not tell: DateInterval::createFromDateString('-30 seconds') does not set it
        if ($now->add($this->leeway) < $now) {
            throw new LogicException('The leeway cannot be negative');
        }
    }

    /**
     * {@inheritdoc}
     */
    public function validateToken(
        #[SensitiveParameter]
        string $token,
        ServerRequestInterface $request
    ): ValidatedToken {
        $jwt = $this->parseVerifiedToken($token);
        $claims = $jwt->claims();

        if ($this->issuer !== null && $claims->get('iss') !== $this->issuer) {
            throw OAuthServerException::accessDenied('The token was not issued by this authorization server');
        }

        $identifier = $this->getStringClaim($claims, 'jti');
        $subject = $this->getStringClaim($claims, 'sub');
        $audience = $claims->get('aud', []);

        if ($this->isJwtProfileToken($jwt)) {
            // RFC 9068: the audience are the resource servers
            $clientIdentifier = $this->getStringClaim($claims, 'client_id');
            $scopes = $claims->get('scope', '');
            $resources = $audience;
        } else {
            // Access tokens of this library always have the "scopes" claim, even if it is empty. Other JWTs that may be
            // signed with the same key, such as ID tokens, do not.
            if (!$claims->has('scopes')) {
                throw OAuthServerException::accessDenied('The token is not an access token');
            }

            $clientIdentifier = is_array($audience) ? $audience[0] ?? null : null;
            $scopes = $claims->get('scopes');
            $resources = $claims->get('resource', []);
        }

        if (!is_string($clientIdentifier) || $clientIdentifier === '') {
            throw OAuthServerException::accessDenied('The token does not name a client');
        }

        if (is_string($scopes)) {
            $scopes = array_values(array_filter(explode(' ', $scopes), static fn (string $scope): bool => $scope !== ''));
        }

        try {
            $actor = $claims->has('act') ? Actor::fromClaim($claims->get('act')) : null;
        } catch (InvalidArgumentException $exception) {
            throw OAuthServerException::accessDenied('The token has a malformed "act" claim', null, $exception);
        }

        $mayAct = $claims->get('may_act');

        // Ignoring a malformed claim would lift the restriction
        if ($claims->has('may_act') && (!is_array($mayAct) || $mayAct === [])) {
            throw OAuthServerException::accessDenied('The token has a malformed "may_act" claim');
        }

        $confirmation = $claims->get('cnf');

        $validated = new ValidatedToken(
            subject: $subject,
            clientIdentifier: $clientIdentifier,
            scopes: $this->getStringList($scopes),
            expiryDateTime: $claims->get('exp'),
            issuer: $claims->has('iss') ? $this->getStringClaim($claims, 'iss') : null,
            resources: $this->getStringList(is_string($resources) ? [$resources] : $resources),
            actor: $actor,
            mayAct: $mayAct,
            confirmation: $claims->has('cnf') ? (is_array($confirmation) ? $confirmation : []) : null,
            identifier: $identifier,
            claims: $claims->all()
        );

        if ($this->accessTokenRepository->isAccessTokenRevoked($identifier)) {
            throw OAuthServerException::accessDenied('Access token has been revoked');
        }

        return $validated;
    }

    /**
     * @param non-empty-string $token
     */
    private function parseVerifiedToken(
        #[SensitiveParameter]
        string $token
    ): UnencryptedToken {
        if (strlen($token) > self::MAX_TOKEN_LENGTH) {
            throw OAuthServerException::accessDenied('Access token could not be parsed');
        }

        try {
            $jwt = (new Parser(new JoseEncoder()))->parse($token);
        } catch (JwtException | TypeError) {
            // The messages of the parser can quote the token, so they are not passed on.
            // lcobucci/jwt 5.6.0 raises a TypeError for a date claim that is not a scalar.
            throw OAuthServerException::accessDenied('Access token could not be parsed');
        }

        // No extension is supported (RFC 7515, section 4.1.11). Older versions of lcobucci/jwt do not check this.
        if (!$jwt instanceof UnencryptedToken || $jwt->headers()->has('crit')) {
            throw OAuthServerException::accessDenied('Access token could not be parsed');
        }

        if (!(new Validator())->validate($jwt, $this->signatureConstraint)) {
            throw OAuthServerException::accessDenied('Access token could not be verified');
        }

        $now = new DateTimeImmutable();
        $latest = $now->add($this->leeway);

        if ($jwt->isExpired($now) || !$jwt->hasBeenIssuedBefore($latest) || !$jwt->isMinimumTimeBefore($latest)) {
            throw OAuthServerException::accessDenied('Access token is expired or not valid yet');
        }

        return $jwt;
    }

    /**
     * Any other explicit type, such as "logout+jwt", is not an access token.
     */
    private function isJwtProfileToken(UnencryptedToken $jwt): bool
    {
        $type = $jwt->headers()->get('typ');
        $type = is_string($type) ? strtolower($type) : '';

        if ($type !== 'jwt' && !in_array($type, ['at+jwt', 'application/at+jwt'], true)) {
            throw OAuthServerException::accessDenied('The token is not an access token');
        }

        return $type !== 'jwt';
    }

    /**
     * @param non-empty-string $name
     *
     * @return non-empty-string
     */
    private function getStringClaim(DataSet $claims, string $name): string
    {
        $value = $claims->get($name);

        if (!is_string($value) || $value === '') {
            throw OAuthServerException::accessDenied('The token has a missing or malformed "' . $name . '" claim');
        }

        return $value;
    }

    /**
     * @return list<non-empty-string>
     */
    private function getStringList(mixed $values): array
    {
        if (!is_array($values)) {
            throw OAuthServerException::accessDenied('The token has a malformed scope or resource claim');
        }

        $list = [];

        foreach ($values as $value) {
            if (!is_string($value) || $value === '') {
                throw OAuthServerException::accessDenied('The token has a malformed scope or resource claim');
            }

            $list[] = $value;
        }

        return $list;
    }
}
