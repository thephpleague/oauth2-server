<?php

/**
 * Abstract authorization grant.
 *
 * @author      Julián Gutiérrez <juliangut@gmail.com>
 * @copyright   Copyright (c) Alex Bilbie
 * @license     http://mit-license.org/
 *
 * @link        https://github.com/thephpleague/oauth2-server
 */

declare(strict_types=1);

namespace League\OAuth2\Server\Grant;

use DateInterval;
use DateTimeImmutable;
use InvalidArgumentException;
use League\OAuth2\Server\AuthenticationContext;
use League\OAuth2\Server\AuthenticationRequirements;
use League\OAuth2\Server\Entities\AccessTokenEntityInterface;
use League\OAuth2\Server\Entities\AuthenticationContextAwareInterface;
use League\OAuth2\Server\Entities\ClientEntityInterface;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\RequestTypes\AuthenticationRequirementsAwareInterface;
use League\OAuth2\Server\RequestTypes\AuthorizationRequest;
use League\OAuth2\Server\RequestTypes\AuthorizationRequestInterface;
use LogicException;
use Psr\Http\Message\ServerRequestInterface;

use function array_diff_key;
use function array_filter;
use function explode;
use function http_build_query;
use function is_array;
use function json_decode;
use function preg_match;
use function strlen;

abstract class AbstractAuthorizeGrant extends AbstractGrant
{
    private const MAX_ACR_VALUES_LENGTH = 2048;

    /**
     * 68 years, the largest 32-bit integer
     */
    private const LARGEST_MAX_AGE = 2147483647;

    /**
     * Seconds the clock that recorded an authentication may be ahead
     */
    private const AUTH_TIME_LEEWAY = 60;

    private bool $stepUpAuthenticationEnabled = false;

    /**
     * The authorization request that is being completed, see {@see withAuthorizationRequest()}
     */
    private ?AuthorizationRequestInterface $completedAuthorizationRequest = null;

    /**
     * Honour the `acr_values` and `max_age` parameters of authorization
     * requests (RFC 9470). They are ignored without this call.
     *
     * The access token entity has to implement
     * {@see \League\OAuth2\Server\Entities\AuthenticationContextAwareInterface},
     * and the application has to report how and when the user authenticated with
     * {@see AuthenticationRequirementsAwareInterface::setAuthenticationContext()}
     * before it completes an authorization request.
     */
    public function enableStepUpAuthentication(): void
    {
        $this->stepUpAuthenticationEnabled = true;
    }

    /**
     * Get a copy of the grant that completes this authorization request. It throws a LogicException if an override of
     * completeAuthorizationRequest() loses something of the request that the code or access token has to keep.
     */
    public function withAuthorizationRequest(AuthorizationRequestInterface $authorizationRequest): static
    {
        $grant = clone $this;
        $grant->completedAuthorizationRequest = $authorizationRequest;

        return $grant;
    }

    /**
     * {@inheritdoc}
     *
     * @throws LogicException Also if this is an authorization code that lost its authentication context
     */
    protected function encrypt(string $unencryptedData): string
    {
        if ($this->completedAuthorizationRequest !== null) {
            $payload = json_decode($unencryptedData, true);

            if (is_array($payload) && isset($payload['auth_code_id'])) {
                $this->assertAuthenticationContextIsKept(
                    AuthenticationContext::fromPayload($payload),
                    $this->completedAuthorizationRequest
                );
            }
        }

        return parent::encrypt($unencryptedData);
    }

    /**
     * {@inheritdoc}
     *
     * @throws LogicException Also if an override of completeAuthorizationRequest() lost the authentication context
     */
    protected function issueAccessToken(
        DateInterval $accessTokenTTL,
        ClientEntityInterface $client,
        string|null $userIdentifier,
        array $scopes = []
    ): AccessTokenEntityInterface {
        $accessToken = parent::issueAccessToken($accessTokenTTL, $client, $userIdentifier, $scopes);

        if ($this->completedAuthorizationRequest !== null) {
            $this->assertAuthenticationContextIsKept(
                $accessToken instanceof AuthenticationContextAwareInterface ? $accessToken->getAuthenticationContext() : null,
                $this->completedAuthorizationRequest
            );
        }

        return $accessToken;
    }

    /**
     * @param array<array-key,mixed> $params
     */
    public function makeRedirectUri(string $uri, array $params = [], string $queryDelimiter = '?'): string
    {
        $uri .= str_contains($uri, $queryDelimiter) ? '&' : $queryDelimiter;

        return $uri . http_build_query($params);
    }

    protected function createAuthorizationRequest(): AuthorizationRequestInterface
    {
        return new AuthorizationRequest();
    }

    /**
     * Get the client redirect URI.
     */
    protected function getClientRedirectUri(ClientEntityInterface $client): string
    {
        return is_array($client->getRedirectUri())
            ? $client->getRedirectUri()[0]
            : $client->getRedirectUri();
    }

    /**
     * Set the `acr_values` and `max_age` parameters of the request on the
     * authorization request, which must have its client and scopes already.
     *
     * @throws OAuthServerException
     * @throws LogicException       When the authorization request or the access token cannot carry what is needed
     */
    protected function applyAuthenticationRequirements(
        AuthorizationRequestInterface $authorizationRequest,
        ServerRequestInterface $request
    ): void {
        if (!$this->stepUpAuthenticationEnabled) {
            return;
        }

        $requirements = $this->parseAuthenticationRequirements($request);

        if ($requirements === null) {
            return;
        }

        if (!$authorizationRequest instanceof AuthenticationRequirementsAwareInterface) {
            throw new LogicException(
                'The authorization request implementation must implement '
                . AuthenticationRequirementsAwareInterface::class
                . ' to support RFC 9470 step up authentication.'
            );
        }

        // Do not bother the user if the result cannot be used
        $this->assertAuthenticationContextSupport(
            $authorizationRequest->getClient(),
            $authorizationRequest->getScopes(),
            null
        );

        $authorizationRequest->setAuthenticationRequirements($requirements);
    }

    /**
     * @throws OAuthServerException
     */
    private function parseAuthenticationRequirements(ServerRequestInterface $request): ?AuthenticationRequirements
    {
        $acrValues = $this->getQueryStringParameter('acr_values', $request);
        $maxAge = $this->getQueryStringParameter('max_age', $request);

        // "0" is a requirement, so do not check for an empty value here
        if ($acrValues === null && $maxAge === null) {
            return null;
        }

        if ($maxAge !== null && (preg_match('/\A\d{1,10}\z/', $maxAge) !== 1 || (int) $maxAge > self::LARGEST_MAX_AGE)) {
            throw OAuthServerException::invalidRequest('max_age', 'The `max_age` parameter must be a number of seconds');
        }

        if ($acrValues !== null && strlen($acrValues) > self::MAX_ACR_VALUES_LENGTH) {
            throw OAuthServerException::invalidRequest('acr_values', 'The `acr_values` parameter is too long');
        }

        try {
            return new AuthenticationRequirements(
                $acrValues === null ? [] : array_filter(explode(' ', $acrValues), static fn (string $acr) => $acr !== ''),
                $maxAge === null ? null : (int) $maxAge,
                new DateTimeImmutable()
            );
        } catch (InvalidArgumentException $exception) {
            throw OAuthServerException::invalidRequest('acr_values', previous: $exception);
        }
    }

    /**
     * Check the authentication that the application reported against what the
     * client asked for, and return it for use in the access token. An override of
     * completeAuthorizationRequest() must call this and add the result to the
     * payload of the authorization code with
     * {@see AuthenticationContext::toPayload()}, or issue the access token with
     * issueWithAuthenticationContext().
     *
     * An authentication that is not good enough is an error even if the
     * application did not set a user or an approval, as it may have stopped
     * right there. A denied request needs no report.
     *
     * @throws OAuthServerException If the authentication does not meet the requirements
     * @throws LogicException       If the application has to do something else first
     */
    protected function getVerifiedAuthenticationContext(
        AuthorizationRequestInterface $authorizationRequest,
        string $queryDelimiter = '?'
    ): ?AuthenticationContext {
        if (!$authorizationRequest instanceof AuthenticationRequirementsAwareInterface) {
            return null;
        }

        $requirements = $authorizationRequest->getAuthenticationRequirements();
        $context = $authorizationRequest->getAuthenticationContext();

        if ($requirements === null && $context === null) {
            return null;
        }

        if (!$this->stepUpAuthenticationEnabled) {
            throw new LogicException('Call enableStepUpAuthentication() on the grant to use an authentication context');
        }

        if ($context === null) {
            if (!$authorizationRequest->isAuthorizationApproved()) {
                return null;
            }

            throw new LogicException(
                'The client has authentication requirements, so setAuthenticationContext() must be called on the'
                . ' authorization request before it is completed'
            );
        }

        if ($requirements?->isMetBy($context) === false) {
            throw OAuthServerException::unmetAuthenticationRequirements(redirectUri: $this->makeRedirectUri(
                $authorizationRequest->getRedirectUri() ?? $this->getClientRedirectUri($authorizationRequest->getClient()),
                ['state' => $authorizationRequest->getState()],
                $queryDelimiter
            ));
        }

        if (!$authorizationRequest->isAuthorizationApproved() || $context->toClaims() === []) {
            return null;
        }

        $now = new DateTimeImmutable();
        $secondsAhead = ($context->getAuthTime() ?? $now)->getTimestamp() - $now->getTimestamp();

        // It would count as recent for longer than resource servers allow
        if ($secondsAhead > self::AUTH_TIME_LEEWAY) {
            throw new LogicException('The time of the authentication is in the future');
        }

        // Resource servers may reject even a small difference
        if ($secondsAhead > 0) {
            $context = new AuthenticationContext($context->getAcr(), $now);
        }

        $this->assertAuthenticationContextSupport(
            $authorizationRequest->getClient(),
            $authorizationRequest->getScopes(),
            $authorizationRequest->getUser()?->getIdentifier()
        );

        return $context;
    }

    /**
     * Notice when an override of completeAuthorizationRequest() leaves out how and when the user authenticated. It has
     * probably not checked the requirements of the client either.
     *
     * @param AuthenticationContext|null $kept What the authorization code or access token has
     *
     * @throws LogicException
     */
    private function assertAuthenticationContextIsKept(
        ?AuthenticationContext $kept,
        AuthorizationRequestInterface $authorizationRequest
    ): void {
        if (!$authorizationRequest instanceof AuthenticationRequirementsAwareInterface) {
            return;
        }

        $expected = $authorizationRequest->getAuthenticationContext()?->toClaims() ?? [];
        $claims = $kept?->toClaims() ?? [];

        if (
            array_diff_key($expected, $claims) !== []
            || ($claims === [] && $authorizationRequest->getAuthenticationRequirements() !== null)
        ) {
            throw new LogicException(
                'The authentication context of the authorization request was lost. An override of'
                . ' completeAuthorizationRequest() must use getVerifiedAuthenticationContext()'
            );
        }
    }
}
