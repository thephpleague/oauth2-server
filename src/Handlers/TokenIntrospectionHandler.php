<?php

/**
 * @author      Hafez Divandari <hafezdivandari@gmail.com>
 * @copyright   Copyright (c) Alex Bilbie
 * @license     http://mit-license.org/
 *
 * @link        https://github.com/thephpleague/oauth2-server
 */

declare(strict_types=1);

namespace League\OAuth2\Server\Handlers;

use DateTimeInterface;
use League\OAuth2\Server\Entities\ClientEntityInterface;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\RequestEvent;
use League\OAuth2\Server\ResponseTypes\IntrospectionResponse;
use League\OAuth2\Server\ResponseTypes\IntrospectionResponseTypeInterface;
use LogicException;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;

use function in_array;
use function is_numeric;
use function time;

/**
 * Token introspection endpoint (RFC 7662).
 *
 * The caller must be an authenticated confidential client: a public client_id alone would let anyone scan
 * for valid tokens (sections 2.1 and 4). By default it can only introspect tokens that were issued to it
 * and access tokens that name it as an audience. Override mayIntrospect() to authorize resource servers.
 * A token that the caller may not know about is reported as {"active": false} (section 2.2).
 *
 * Contract for refresh tokens: introspection is a read, and may be repeated any number of times. It asks
 * RefreshTokenRepositoryInterface::isRefreshTokenRevoked() for the state of the token, after all other
 * checks have passed. If your implementation of that method has side effects, such as atomically claiming
 * the token for redemption, override isRefreshTokenRevoked() of this handler with a lookup that has none.
 *
 * An access token outside its validity period is reported as inactive, whatever the validator accepts. This
 * relies on the "exp" and "nbf" that the validator returns, and allows no leeway.
 *
 * Failures of the repositories are not caught, so that an outage is not reported as an inactive token.
 */
class TokenIntrospectionHandler extends AbstractTokenHandler
{
    private ?IntrospectionResponseTypeInterface $responseType = null;

    protected function getResponseType(): IntrospectionResponseTypeInterface
    {
        return $this->responseType === null ? new IntrospectionResponse() : clone $this->responseType;
    }

    public function setResponseType(IntrospectionResponseTypeInterface $responseType): void
    {
        $this->responseType = $responseType;
    }

    /**
     * {@inheritdoc}
     */
    public function respondToRequest(ServerRequestInterface $request, ResponseInterface $response): ResponseInterface
    {
        $client = $this->validateClient($request);
        $token = $this->resolveToken($request);

        $responseType = $this->getResponseType();

        if ($token !== null && $this->isActiveFor($client, $token['type'], $token['data'], $request)) {
            $responseType->setActive(true);
            $responseType->setTokenType($token['type']);
            $responseType->setTokenData($token['data']);
        } else {
            $responseType->setActive(false);
        }

        return $responseType->generateHttpResponse($response);
    }

    /**
     * Authenticate the caller, which has to be a confidential client.
     *
     * {@inheritdoc}
     */
    protected function validateClient(ServerRequestInterface $request): ClientEntityInterface
    {
        $client = parent::validateClient($request);

        if ($client->isConfidential() === false) {
            $this->getEmitter()->emit(new RequestEvent(RequestEvent::CLIENT_AUTHENTICATION_FAILED, $request));

            throw OAuthServerException::invalidClient($request);
        }

        return $client;
    }

    /**
     * Decide whether the authenticated client may see the given token.
     *
     * Override this method to let a resource server introspect tokens that were issued to other clients.
     * Extend the default rather than replace it, and be careful with refresh tokens: they are of no use to
     * a resource server, which might mistake an active one for an access token.
     *
     * @param non-empty-string               $tokenType "access_token" or "refresh_token"
     * @param array<non-empty-string, mixed> $tokenData
     */
    protected function mayIntrospect(ClientEntityInterface $client, string $tokenType, array $tokenData): bool
    {
        return $this->isIssuedTo($client, $tokenData)
            || ($tokenType === 'access_token'
                && in_array($client->getIdentifier(), (array) ($tokenData['aud'] ?? []), true));
    }

    /**
     * Whether the refresh token has been revoked. Must not have side effects, see the class description.
     */
    protected function isRefreshTokenRevoked(string $refreshTokenId): bool
    {
        return $this->refreshTokenRepository->isRefreshTokenRevoked($refreshTokenId);
    }

    /**
     * @param non-empty-string               $tokenType
     * @param array<non-empty-string, mixed> $tokenData
     */
    private function isActiveFor(
        ClientEntityInterface $client,
        string $tokenType,
        array $tokenData,
        ServerRequestInterface $request
    ): bool {
        if ($this->mayIntrospect($client, $tokenType, $tokenData) === false) {
            if ($tokenType === 'refresh_token') {
                $this->getEmitter()->emit(new RequestEvent(RequestEvent::REFRESH_TOKEN_CLIENT_FAILED, $request));
            }

            return false;
        }

        if ($tokenType === 'refresh_token') {
            return $tokenData['expire_time'] >= time()
                && $this->isRefreshTokenRevoked($tokenData['refresh_token_id']) === false;
        }

        // The validator has already checked everything else. It may accept a token outside its validity period, as
        // it has to for the revocation endpoint.
        return $this->isWithinValidityPeriod($tokenData);
    }

    /**
     * Whether the token has not expired and may already be used (RFC 7662, section 4). A claim that the token does
     * not have sets no limit.
     *
     * @param array<non-empty-string, mixed> $tokenData
     */
    private function isWithinValidityPeriod(array $tokenData): bool
    {
        $now = time();
        $expiresAt = $this->getTimestamp($tokenData, 'exp');
        $notBefore = $this->getTimestamp($tokenData, 'nbf');

        return ($expiresAt === null || $expiresAt > $now) && ($notBefore === null || $notBefore <= $now);
    }

    /**
     * @param array<non-empty-string, mixed> $tokenData
     */
    private function getTimestamp(array $tokenData, string $claim): ?int
    {
        $value = $tokenData[$claim] ?? null;

        return match (true) {
            $value === null => null,
            $value instanceof DateTimeInterface => $value->getTimestamp(),
            is_numeric($value) => (int) $value,
            default => throw new LogicException(
                'The bearer token validator did not return the "' . $claim . '" of the access token as a date or timestamp'
            ),
        };
    }
}
