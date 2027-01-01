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
     * `invalid_token` error instead of `access_denied`. That is a new exception
     * with the original one as the previous exception. It keeps the hint and a
     * payload that was changed with setPayload(). A request without a token gets
     * a challenge without an error code.
     *
     * An exception of a subclass of OAuthServerException is never replaced. Use
     * the error type `invalid_token` in it if the challenge should say so.
     *
     * An `access_denied` error with status 403 about a request with a token gets
     * no challenge, because a new token would not help.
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

        $isDeniedToken = $exception->getErrorType() === 'access_denied' && $this->hasBearerToken($request);

        // The token was understood, but access is refused for another reason. A
        // challenge would ask the client for a new token, which does not help.
        if ($isDeniedToken && $exception->getHttpStatusCode() === 403) {
            return $exception;
        }

        if (
            $isDeniedToken
            && $exception->getHttpStatusCode() === 401
            // The application may have its own handling for a subclass
            && $exception::class === OAuthServerException::class
        ) {
            return $this->createInvalidToken($exception, $challenge);
        }

        $exception->setBearerChallenge($exception->getBearerChallenge()?->withDefaults($challenge) ?? $challenge);

        return $exception;
    }

    /**
     * Keeps a payload that the validator has changed, which may have been done
     * to hide something such as the hint.
     */
    private function createInvalidToken(OAuthServerException $exception, BearerChallenge $challenge): OAuthServerException
    {
        $invalidToken = OAuthServerException::invalidToken($exception->getHint(), $challenge, $exception);
        $payload = $exception->getPayload();

        if (($payload['error'] ?? null) === $exception->getErrorType()) {
            $payload['error'] = $invalidToken->getErrorType();
        }

        if (($payload['error_description'] ?? null) === $exception->getMessage()) {
            $payload['error_description'] = $invalidToken->getMessage();
        }

        $invalidToken->setPayload($payload);

        return $invalidToken;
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
