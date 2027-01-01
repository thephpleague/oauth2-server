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

use League\OAuth2\Server\DPoP\DPoPChallenge;
use League\OAuth2\Server\DPoP\DPoPProofValidator;
use League\OAuth2\Server\DPoP\DPoPTokenBinding;
use League\OAuth2\Server\Exception\OAuthServerException;
use LogicException;
use Psr\Http\Message\ServerRequestInterface;

use function count;
use function in_array;
use function preg_match;

/**
 * Adds the DPoP authentication scheme to another validator, which keeps the job of validating the access token itself.
 *
 * The other validator gets the access token with the Bearer scheme, whatever scheme the client used. It has to pass the
 * confirmation of the token to {@see DPoPTokenBinding::check()}, as {@see BearerTokenValidator} does.
 *
 * @see https://www.rfc-editor.org/rfc/rfc9449#section-7
 */
final class DPoPTokenValidator implements AuthorizationValidatorInterface
{
    private DPoPChallenge $challenge;

    /**
     * @param bool $required Whether to reject every request that does not use the DPoP scheme
     */
    public function __construct(
        private readonly AuthorizationValidatorInterface $validator,
        private readonly DPoPProofValidator $proofValidator,
        DPoPChallenge $challenge = new DPoPChallenge(),
        private readonly bool $required = false
    ) {
        $this->challenge = $challenge->withAlgorithms($proofValidator->getAlgorithms());
    }

    /**
     * {@inheritdoc}
     *
     * @throws LogicException If the other validator does not check the confirmation
     */
    public function validateAuthorization(ServerRequestInterface $request): ServerRequestInterface
    {
        $request = $request->withoutAttribute('oauth_dpop_jkt');
        $credentials = $request->getHeader('authorization');

        if (count($credentials) > 1) {
            throw $this->withError(
                OAuthServerException::invalidRequest('Authorization', 'Multiple methods used to include access token')
            );
        }

        $credentials = $credentials[0] ?? '';

        return preg_match('/^\s*DPoP(?:\s|$)/i', $credentials) === 1
            ? $this->validateDPoPToken($request, $credentials)
            : $this->validateOtherToken($request);
    }

    private function validateDPoPToken(ServerRequestInterface $request, string $credentials): ServerRequestInterface
    {
        if (preg_match('/^\s*DPoP +([a-z0-9\-._~+\/]+=*)\s*$/iD', $credentials, $matches) !== 1) {
            throw $this->withError(OAuthServerException::accessDenied('Malformed DPoP credentials'));
        }

        $proof = $this->proofValidator->check($request, $matches[1], $this->challenge);
        $binding = new DPoPTokenBinding($proof->keyThumbprint);

        try {
            $validatedRequest = $this->validator->validateAuthorization(
                $request
                    ->withHeader('Authorization', 'Bearer ' . $matches[1])
                    ->withAttribute(DPoPTokenBinding::class, $binding)
            );
        } catch (OAuthServerException $exception) {
            throw $this->withError($exception);
        }

        $binding->assertChecked();

        // Not before the token is known to be valid, so that the storage cannot be filled without one
        $this->proofValidator->claim($proof, $this->challenge);

        return $validatedRequest
            ->withHeader('Authorization', $credentials)
            ->withoutAttribute(DPoPTokenBinding::class)
            ->withAttribute('oauth_dpop_jkt', $proof->keyThumbprint);
    }

    private function validateOtherToken(ServerRequestInterface $request): ServerRequestInterface
    {
        $binding = new DPoPTokenBinding(null);

        try {
            if ($this->required) {
                throw OAuthServerException::accessDenied('The access token must be sent with the DPoP scheme');
            }

            $validatedRequest = $this->validator->validateAuthorization(
                $request->withAttribute(DPoPTokenBinding::class, $binding)
            );
        } catch (OAuthServerException $exception) {
            // The error is not about the DPoP scheme, so the challenge only says that the scheme is supported
            // (RFC 9449, section 7.2)
            if ($exception->getHttpStatusCode() === 401 && !$exception->hasRedirect()) {
                $exception->setDPoPChallenge($this->challenge);
            }

            throw $exception;
        }

        $binding->assertChecked();

        return $validatedRequest->withoutAttribute(DPoPTokenBinding::class);
    }

    /**
     * Add the challenge to an error about a request that used the DPoP scheme.
     */
    private function withError(OAuthServerException $exception): OAuthServerException
    {
        // Server errors are not about the credentials
        if ($exception->hasRedirect() || !in_array($exception->getHttpStatusCode(), [400, 401, 403], true)) {
            return $exception;
        }

        // The token was understood, but access is refused for another reason. A challenge would ask the client for a new
        // token, which does not help
        if ($exception->getErrorType() === 'access_denied' && $exception->getHttpStatusCode() === 403) {
            return $exception;
        }

        // `access_denied` is not an error code of a resource server (RFC 6750, section 3.1). The application may have its
        // own handling for a subclass
        if (
            $exception->getErrorType() === 'access_denied'
            && $exception->getHttpStatusCode() === 401
            && $exception::class === OAuthServerException::class
        ) {
            $exception = $this->createInvalidToken($exception);
        }

        // The application may have removed the message from the body
        $description = ($exception->getPayload()['error_description'] ?? null) === $exception->getMessage()
            ? $exception->getMessage()
            : null;

        $exception->setDPoPChallenge(
            $exception->getErrorType() === 'access_denied'
                ? $this->challenge
                : $this->challenge->withError($exception->getErrorType(), $description)
        );

        return $exception;
    }

    /**
     * Keeps a payload that the other validator has changed.
     */
    private function createInvalidToken(OAuthServerException $exception): OAuthServerException
    {
        $invalidToken = new OAuthServerException(
            'The access token provided is expired, revoked, malformed, or invalid for other reasons.',
            19,
            'invalid_token',
            401,
            $exception->getHint(),
            null,
            $exception
        );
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
}
