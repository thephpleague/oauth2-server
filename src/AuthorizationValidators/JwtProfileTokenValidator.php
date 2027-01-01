<?php

/**
 * @author      Alex Bilbie <hello@alexbilbie.com>
 * @copyright   Copyright (c) Alex Bilbie
 * @license     http://mit-license.org/
 *
 * @link        https://github.com/thephpleague/oauth2-server
 */

declare(strict_types=1);

namespace League\OAuth2\Server\AuthorizationValidators;

use DateInterval;
use DateTimeImmutable;
use Lcobucci\JWT\Encoding\JoseEncoder;
use Lcobucci\JWT\Exception as JwtException;
use Lcobucci\JWT\Signer\Key\InMemory;
use Lcobucci\JWT\Signer\Rsa\Sha256;
use Lcobucci\JWT\Token\Parser;
use Lcobucci\JWT\UnencryptedToken;
use Lcobucci\JWT\Validation\Constraint;
use Lcobucci\JWT\Validation\Constraint\IssuedBy;
use Lcobucci\JWT\Validation\Constraint\PermittedFor;
use Lcobucci\JWT\Validation\Constraint\SignedWith;
use Lcobucci\JWT\Validation\RequiredConstraintsViolated;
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
use function array_is_list;
use function array_values;
use function count;
use function explode;
use function in_array;
use function is_array;
use function is_float;
use function is_int;
use function is_string;
use function preg_match;
use function sprintf;
use function strtolower;

/**
 * Validates access tokens in the format of RFC 9068 (JWT Profile for OAuth 2.0
 * Access Tokens), as issued with JwtProfileAccessTokenTrait, and rejects any
 * other JWT, including those issued with AccessTokenTrait.
 *
 * Pass it as the third argument of the ResourceServer. It verifies tokens with
 * the public key given here, not with the one given to the ResourceServer.
 */
class JwtProfileTokenValidator implements AuthorizationValidatorInterface
{
    /**
     * @var list<Constraint>
     */
    private array $constraints;

    private DateInterval $leeway;

    /**
     * @param CryptKeyInterface|string $publicKey          The RSA public key of the authorization server
     * @param string                   $issuer             The exact "iss" value of the authorization server
     * @param string                   $resourceIdentifier The identifier of this resource server, which "aud" must contain
     * @param DateInterval|null        $leeway             The tolerated clock skew
     */
    public function __construct(
        private AccessTokenRepositoryInterface $accessTokenRepository,
        CryptKeyInterface|string $publicKey,
        string $issuer,
        string $resourceIdentifier,
        ?DateInterval $leeway = null
    ) {
        if ($issuer === '') {
            throw new LogicException('The expected issuer cannot be empty');
        }

        if ($resourceIdentifier === '') {
            throw new LogicException('The resource server identifier cannot be empty');
        }

        $this->leeway = $leeway ?? new DateInterval('PT0S');

        $now = new DateTimeImmutable();

        // The "invert" property does not tell: DateInterval::createFromDateString('-30 seconds') does not set it
        if ($now->add($this->leeway) < $now) {
            throw new LogicException('The leeway cannot be negative');
        }

        if ($publicKey instanceof CryptKeyInterface === false) {
            $publicKey = new CryptKey($publicKey);
        }

        $publicKeyContents = $publicKey->getKeyContents();

        if ($publicKeyContents === '') {
            throw new RuntimeException('Public key is empty');
        }

        $this->constraints = [
            // Pins RS256: a token with any other "alg" header, including "none", is rejected
            new SignedWith(new Sha256(), InMemory::plainText($publicKeyContents, $publicKey->getPassPhrase() ?? '')),
            new IssuedBy($issuer),
            new PermittedFor($resourceIdentifier),
        ];
    }

    /**
     * {@inheritdoc}
     */
    public function validateAuthorization(ServerRequestInterface $request): ServerRequestInterface
    {
        $token = $this->parseToken($this->getBearerToken($request));

        $this->assertTokenType($token);

        try {
            (new Validator())->assert($token, ...$this->constraints);
        } catch (RequiredConstraintsViolated $exception) {
            throw OAuthServerException::invalidToken('Access token could not be verified', previous: $exception);
        }

        $claims = $this->getValidatedClaims($token);

        $this->assertValidNow($token);

        if ($this->accessTokenRepository->isAccessTokenRevoked($claims['jti'])) {
            throw OAuthServerException::invalidToken('Access token has been revoked');
        }

        return $request
            ->withAttribute('oauth_access_token_id', $claims['jti'])
            ->withAttribute('oauth_client_id', $claims['client_id'])
            ->withAttribute('oauth_user_id', $claims['sub'])
            ->withAttribute('oauth_scopes', $claims['scopes'])
            ->withAttribute('oauth_audience', $claims['aud']);
    }

    /**
     * @return non-empty-string
     */
    private function getBearerToken(ServerRequestInterface $request): string
    {
        // Without credentials there is no token to call invalid (RFC 6750, section 3.1)
        if ($request->hasHeader('authorization') === false) {
            throw OAuthServerException::accessDenied('Missing "Authorization" header');
        }

        $header = $request->getHeader('authorization');

        if (count($header) !== 1 || preg_match('/^\s*Bearer\s+(\S+)\s*$/i', $header[0], $matches) !== 1) {
            throw OAuthServerException::accessDenied('Missing "Bearer" token');
        }

        return $matches[1];
    }

    /**
     * @param non-empty-string $jwt
     */
    private function parseToken(
        #[SensitiveParameter]
        string $jwt
    ): UnencryptedToken {
        try {
            $token = (new Parser(new JoseEncoder()))->parse($jwt);
        } catch (JwtException | TypeError) {
            // The parser's messages can quote the token, so they are not passed on.
            // lcobucci/jwt 5.6 raises a TypeError for a date claim that is not a scalar.
            throw OAuthServerException::invalidToken('Access token could not be parsed');
        }

        if (!$token instanceof UnencryptedToken) {
            throw OAuthServerException::invalidToken('Access token is encrypted');
        }

        return $token;
    }

    /**
     * Keeps ID tokens and other JWTs signed with the same key from being used
     * as access tokens (RFC 9068, sections 4 and 5).
     */
    private function assertTokenType(UnencryptedToken $token): void
    {
        $type = $token->headers()->get('typ');

        // Media types are case-insensitive (RFC 7515, section 4.1.9)
        if (!is_string($type) || !in_array(strtolower($type), ['at+jwt', 'application/at+jwt'], true)) {
            throw OAuthServerException::invalidToken('Access token is not of the type at+jwt');
        }

        // No extension is supported (RFC 7515, section 4.1.11). lcobucci/jwt checks this since 5.7.
        if ($token->headers()->has('crit')) {
            throw OAuthServerException::invalidToken('Access token uses unsupported critical headers');
        }
    }

    /**
     * Check that the claims required by RFC 9068, section 2.2 are there with the
     * types of RFC 7519, section 4.1. The parser converts "aud" and the dates,
     * so this looks at the claims as they were signed.
     *
     * @return array{jti: non-empty-string, client_id: non-empty-string, sub: non-empty-string, aud: list<non-empty-string>, scopes: list<non-empty-string>}
     */
    private function getValidatedClaims(UnencryptedToken $token): array
    {
        $encoder = new JoseEncoder();
        $json = $encoder->base64UrlDecode($token->claims()->toString());
        $claims = $json === '' ? null : $encoder->jsonDecode($json);

        if (!is_array($claims)) {
            throw OAuthServerException::invalidToken('Access token could not be parsed');
        }

        foreach (['exp', 'iat'] as $name) {
            if (!is_int($claims[$name] ?? null) && !is_float($claims[$name] ?? null)) {
                throw $this->invalidClaim($name);
            }
        }

        $this->getStringClaim($claims, 'iss');

        $audience = $claims['aud'] ?? null;
        $audience = is_string($audience) ? [$audience] : $audience;

        if (!is_array($audience) || !array_is_list($audience)) {
            throw $this->invalidClaim('aud');
        }

        $validAudience = [];

        foreach ($audience as $resource) {
            if (!is_string($resource) || $resource === '') {
                throw $this->invalidClaim('aud');
            }

            $validAudience[] = $resource;
        }

        $scope = $claims['scope'] ?? '';

        if (!is_string($scope)) {
            throw $this->invalidClaim('scope');
        }

        return [
            'jti' => $this->getStringClaim($claims, 'jti'),
            'client_id' => $this->getStringClaim($claims, 'client_id'),
            'sub' => $this->getStringClaim($claims, 'sub'),
            'aud' => $validAudience,
            'scopes' => array_values(array_filter(explode(' ', $scope), static fn (string $value): bool => $value !== '')),
        ];
    }

    /**
     * @param array<mixed> $claims
     *
     * @return non-empty-string
     */
    private function getStringClaim(array $claims, string $name): string
    {
        $value = $claims[$name] ?? null;

        if (!is_string($value) || $value === '') {
            throw $this->invalidClaim($name);
        }

        return $value;
    }

    private function invalidClaim(string $name): OAuthServerException
    {
        return OAuthServerException::invalidToken(sprintf('Access token has a missing or malformed "%s" claim', $name));
    }

    /**
     * Not done with a constraint of lcobucci/jwt: StrictValidAt demands an "nbf"
     * claim, which RFC 9068 does not have, LooseValidAt is deprecated, and
     * PermissiveValidAt does not exist before 5.7.
     */
    private function assertValidNow(UnencryptedToken $token): void
    {
        $now = new DateTimeImmutable();
        $latest = $now->add($this->leeway);

        if (
            $token->isExpired($now->sub($this->leeway))
            || !$token->hasBeenIssuedBefore($latest)
            || !$token->isMinimumTimeBefore($latest)
        ) {
            throw OAuthServerException::invalidToken('Access token is expired or not valid yet');
        }
    }
}
