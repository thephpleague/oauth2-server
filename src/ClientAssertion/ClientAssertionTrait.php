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

use League\OAuth2\Server\Entities\ClientAssertionEntityInterface;
use League\OAuth2\Server\Entities\ClientEntityInterface;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\RequestEvent;
use Psr\Http\Message\ServerRequestInterface;

use function implode;
use function is_string;
use function preg_match;

/**
 * Client authentication with a signed JWT, for classes that have getClientEntityOrFail() and an event emitter.
 */
trait ClientAssertionTrait
{
    private ?ClientAssertionValidator $clientAssertionValidator = null;

    public function setClientAssertionValidator(ClientAssertionValidator $clientAssertionValidator): void
    {
        $this->clientAssertionValidator = $clientAssertionValidator;
    }

    /**
     * Authenticate the client with the assertion in the request.
     *
     * An assertion that cannot be used is never ignored, whether it is invalid, sent along with another authentication
     * method, or not supported because there is no validator. If this returns null, call
     * {@see assertNoClientAssertionRequired()} once the client is known.
     *
     * @throws OAuthServerException
     *
     * @return ClientEntityInterface|null Null if the request has no assertion
     */
    protected function validateClientAssertion(ServerRequestInterface $request): ?ClientEntityInterface
    {
        $parameters = (array) $request->getParsedBody();

        // A parameter without a value is treated as omitted (RFC 6749, section 3.2)
        $jwt = $parameters['client_assertion'] ?? '';
        $type = $parameters['client_assertion_type'] ?? '';
        $clientId = $parameters['client_id'] ?? '';

        if ($jwt === '' && $type === '') {
            return null;
        }

        try {
            if ($this->clientAssertionValidator === null) {
                throw new InvalidClientAssertionException('Client assertions are not supported');
            }

            // RFC 7521, section 4.2.1. Other schemes than Basic do not authenticate the client, they may come from a
            // gateway.
            if (
                ($parameters['client_secret'] ?? '') !== ''
                || preg_match('/(?:\A|,)\s*Basic(?:\s|\z)/i', implode(',', $request->getHeader('Authorization'))) === 1
            ) {
                throw new InvalidClientAssertionException('Use only one client authentication method');
            }

            if ($type !== ClientAssertionValidator::ASSERTION_TYPE) {
                throw new InvalidClientAssertionException('The `client_assertion_type` is missing or not supported');
            }

            if (!is_string($jwt)) {
                throw new InvalidClientAssertionException('The `client_assertion` must be a string');
            }

            $assertion = $this->clientAssertionValidator->parse($jwt);

            if ($clientId !== '' && $clientId !== $assertion->clientId) {
                throw new InvalidClientAssertionException('The `client_id` and the client assertion name different clients');
            }
        } catch (InvalidClientAssertionException $exception) {
            throw $this->clientAssertionFailed($request, $exception);
        }

        // The attribute tells that the client is not identified without authentication, clients cannot set it
        $client = $this->getClientEntityOrFail(
            $assertion->clientId,
            $request->withAttribute(ClientAssertion::class, $assertion)
        );

        try {
            $this->clientAssertionValidator->authenticate($assertion, $client);
        } catch (InvalidClientAssertionException $exception) {
            throw $this->clientAssertionFailed($request, $exception);
        }

        return $client;
    }

    /**
     * Refuse a request without an assertion if the client is registered for assertions. This does not depend on a
     * validator being set: without one, the client cannot authenticate at all.
     *
     * @throws OAuthServerException
     */
    protected function assertNoClientAssertionRequired(
        ClientEntityInterface $client,
        ServerRequestInterface $request
    ): void {
        if ($client instanceof ClientAssertionEntityInterface && $client->getClientAssertionKeys() !== null) {
            throw $this->clientAssertionFailed(
                $request,
                new InvalidClientAssertionException('The client has to authenticate with a client assertion')
            );
        }
    }

    private function clientAssertionFailed(
        ServerRequestInterface $request,
        InvalidClientAssertionException $reason
    ): OAuthServerException {
        $this->getEmitter()->emit(new RequestEvent(RequestEvent::CLIENT_AUTHENTICATION_FAILED, $request));

        $error = OAuthServerException::invalidClient($request);
        $exception = new OAuthServerException(
            $error->getMessage(),
            $error->getCode(),
            $error->getErrorType(),
            $error->getHttpStatusCode(),
            $reason->getMessage(),
            null,
            $reason
        );
        $exception->setServerRequest($request);

        return $exception;
    }
}
