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

use InvalidArgumentException;
use League\OAuth2\Server\AuthorizationValidators\AuthorizationValidatorInterface;
use League\OAuth2\Server\AuthorizationValidators\BearerTokenValidator;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\Repositories\AccessTokenRepositoryInterface;
use LogicException;
use Psr\Http\Message\ServerRequestInterface;
use Throwable;

use function in_array;
use function preg_match;

class ResourceServer
{
    private CryptKeyInterface $publicKey;

    private ?BearerChallenge $bearerChallenge = null;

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
        try {
            return $this->getAuthorizationValidator()->validateAuthorization($request);
        } catch (OAuthServerException $exception) {
            throw $this->bearerChallenge === null
                ? $exception
                : $this->addBearerChallenge($exception, $request, $this->bearerChallenge);
        }
    }

    /**
     * Send a `WWW-Authenticate: Bearer` challenge (RFC 6750, section 3) with
     * every rejected request.
     *
     * A request with a Bearer token that is denied then fails with the
     * `invalid_token` error instead of `access_denied`. A request without one
     * gets a challenge without an error code.
     *
     * @throws LogicException If the challenge has no parameters
     */
    public function setBearerChallenge(BearerChallenge $challenge): void
    {
        // Detect an unusable challenge now instead of on the first request
        $challenge->toHeaderValue();

        $this->bearerChallenge = $challenge;
    }

    /**
     * Create the 403 response to a valid token that lacks the scopes needed for
     * an operation, using the configured challenge if there is one.
     *
     * @param list<string> $requiredScopes   All scopes the operation requires, including those the token already has
     * @param string|null  $errorDescription For developers. Printable ASCII without `"` and `\`
     *
     * @throws InvalidArgumentException If the scopes are empty or malformed, or the description is malformed
     */
    public function insufficientScope(array $requiredScopes, ?string $errorDescription = null, ?Throwable $previous = null): OAuthServerException
    {
        return OAuthServerException::insufficientScope(
            $requiredScopes,
            $errorDescription,
            $this->bearerChallenge,
            $previous
        );
    }

    private function addBearerChallenge(OAuthServerException $exception, ServerRequestInterface $request, BearerChallenge $challenge): OAuthServerException
    {
        // Only client errors about the credentials are answered with a challenge
        if ($exception->hasRedirect() || !in_array($exception->getHttpStatusCode(), [400, 401, 403], true)) {
            return $exception;
        }

        if (
            $exception->getErrorType() === 'access_denied'
            && $exception->getHttpStatusCode() === 401
            && $this->hasBearerToken($request)
        ) {
            return OAuthServerException::invalidToken($exception->getHint(), $challenge, $exception);
        }

        $exception->setBearerChallenge($exception->getBearerChallenge()?->withDefaults($challenge) ?? $challenge);

        return $exception;
    }

    /**
     * Another scheme, or `Bearer` without a token, does not count as
     * authentication information (RFC 6750, section 3.1).
     */
    private function hasBearerToken(ServerRequestInterface $request): bool
    {
        return preg_match('/^\s*Bearer\s+\S/i', $request->getHeader('Authorization')[0] ?? '') === 1;
    }
}
