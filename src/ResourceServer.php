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

use DateTimeImmutable;
use InvalidArgumentException;
use League\OAuth2\Server\AuthorizationValidators\AuthorizationValidatorInterface;
use League\OAuth2\Server\AuthorizationValidators\BearerTokenValidator;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\Repositories\AccessTokenRepositoryInterface;
use Psr\Http\Message\ServerRequestInterface;

use function time;

class ResourceServer
{
    private CryptKeyInterface $publicKey;

    public function __construct(
        private AccessTokenRepositoryInterface $accessTokenRepository,
        CryptKeyInterface|string $publicKey,
        private ?AuthorizationValidatorInterface $authorizationValidator = null
    ) {
        if ($publicKey instanceof CryptKeyInterface === false) {
            $publicKey = new CryptKey($publicKey);
        }
        $this->publicKey = $publicKey;
    }

    protected function getAuthorizationValidator(): AuthorizationValidatorInterface
    {
        if ($this->authorizationValidator instanceof AuthorizationValidatorInterface === false) {
            $this->authorizationValidator = new BearerTokenValidator($this->accessTokenRepository);
        }

        if ($this->authorizationValidator instanceof BearerTokenValidator === true) {
            $this->authorizationValidator->setPublicKey($this->publicKey);
        }

        return $this->authorizationValidator;
    }

    /**
     * Determine the access token validity.
     *
     * @throws OAuthServerException
     */
    public function validateAuthenticatedRequest(ServerRequestInterface $request): ServerRequestInterface
    {
        return $this->getAuthorizationValidator()->validateAuthorization($request);
    }

    /**
     * Require that the user authenticated in a certain way or recently (RFC 9470).
     *
     * Call this with the request that validateAuthenticatedRequest() returned.
     * The error is a 401 response with a challenge that tells the client what
     * to ask the authorization server for. A token that does not say how or when
     * the user authenticated does not meet the requirement.
     *
     * @param string[]    $acrValues        The acceptable `acr` values in order of preference, or none if any will do.
     *                                      They are compared as strings, so list every value that is good enough.
     * @param int|null    $maxAge           Seconds since the user last actively authenticated, or null if it does not
     *                                      matter
     * @param int         $leeway           Tolerated clock skew in seconds
     * @param string|null $errorDescription For developers. Printable ASCII without `"` and `\`
     *
     * @throws OAuthServerException     If the authentication does not meet the requirements
     * @throws InvalidArgumentException If nothing is required, or an argument is malformed
     */
    public function requireAuthentication(
        ServerRequestInterface $request,
        array $acrValues = [],
        ?int $maxAge = null,
        int $leeway = 0,
        ?string $errorDescription = null
    ): void {
        if ($leeway < 0) {
            throw new InvalidArgumentException('The leeway cannot be negative');
        }

        $now = time();
        $requirements = new AuthenticationRequirements($acrValues, $maxAge, new DateTimeImmutable('@' . ($now - $leeway)));
        $context = AuthenticationContext::fromClaims([
            'acr' => $request->getAttribute('oauth_acr'),
            'auth_time' => $request->getAttribute('oauth_auth_time'),
        ]);

        $authTime = $context?->getAuthTime()?->getTimestamp() ?? 0;

        // The age is unknown if the time is in the future, and it would count as recent for too long
        if (!$requirements->isMetBy($context) || ($maxAge !== null && $authTime > $now + $leeway)) {
            throw OAuthServerException::insufficientUserAuthentication($requirements, $errorDescription);
        }
    }
}
