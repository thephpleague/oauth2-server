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
use League\OAuth2\Server\Entities\AccessTokenEntityInterface;
use League\OAuth2\Server\Entities\ClientEntityInterface;
use League\OAuth2\Server\Entities\ResourceRestrictedTokenInterface;
use League\OAuth2\Server\Entities\ScopeEntityInterface;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\RequestTypes\AuthorizationRequest;
use League\OAuth2\Server\RequestTypes\AuthorizationRequestInterface;
use League\OAuth2\Server\RequestTypes\ResourceIndicatorAwareInterface;
use LogicException;
use Psr\Http\Message\ServerRequestInterface;

use function array_diff;
use function http_build_query;
use function is_array;
use function json_decode;

abstract class AbstractAuthorizeGrant extends AbstractGrant
{
    /**
     * The authorization request that is being completed, see {@see withAuthorizationRequest()}
     */
    private ?AuthorizationRequestInterface $completedAuthorizationRequest = null;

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
     * @throws LogicException Also if this is an authorization code that lost its resources
     */
    protected function encrypt(string $unencryptedData): string
    {
        if ($this->completedAuthorizationRequest !== null) {
            $payload = json_decode($unencryptedData, true);

            if (is_array($payload) && isset($payload['auth_code_id'])) {
                $this->assertCodeKeepsResources($payload, $this->completedAuthorizationRequest);
            }
        }

        return parent::encrypt($unencryptedData);
    }

    /**
     * {@inheritdoc}
     *
     * @throws LogicException Also if an override of completeAuthorizationRequest() lost the resources
     */
    protected function issueAccessToken(
        DateInterval $accessTokenTTL,
        ClientEntityInterface $client,
        string|null $userIdentifier,
        array $scopes = []
    ): AccessTokenEntityInterface {
        $accessToken = parent::issueAccessToken($accessTokenTTL, $client, $userIdentifier, $scopes);

        if ($this->completedAuthorizationRequest !== null) {
            $this->assertTokenKeepsResources($accessToken, $this->completedAuthorizationRequest);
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
     * Set the RFC 8707 `resource` parameters of the request (section 2.1) on
     * the authorization request, after the application applied its policy.
     *
     * @param ScopeEntityInterface[] $scopes
     * @param string                 $redirectUri Where to send an `invalid_target` error
     *
     * @throws OAuthServerException
     * @throws LogicException       When the authorization request implementation cannot carry the resources
     */
    protected function applyResourcesToAuthorizationRequest(
        AuthorizationRequestInterface $authorizationRequest,
        ServerRequestInterface $request,
        ClientEntityInterface $client,
        array $scopes,
        string $eventName,
        string $redirectUri
    ): void {
        $resources = $this->resolveResources(
            $request,
            $client,
            null,
            $scopes,
            $this->parseResourceIndicators($this->getRawQueryStringParameter('resource', $request), $redirectUri),
            $eventName,
            $redirectUri
        );

        if ($resources === []) {
            return;
        }

        if (!$authorizationRequest instanceof ResourceIndicatorAwareInterface) {
            throw new LogicException(
                'The authorization request implementation must implement '
                . ResourceIndicatorAwareInterface::class
                . ' to support RFC 8707 resource indicators.'
            );
        }

        $authorizationRequest->setResources($resources);
    }

    /**
     * The resources to grant when the authorization request is completed. An
     * override of completeAuthorizationRequest() must add them to the payload of
     * the authorization code as `resources`, or pass them on to
     * issueResourceRestrictedAccessToken().
     *
     * @throws LogicException When the application put something else than URIs in the request
     *
     * @return list<non-empty-string>
     */
    protected function getAuthorizedResources(AuthorizationRequestInterface $authorizationRequest): array
    {
        if (!$authorizationRequest instanceof ResourceIndicatorAwareInterface) {
            return [];
        }

        return $this->normalizeResources($authorizationRequest->getResources())
            ?? throw new LogicException('The resources of the authorization request must be a list of non-empty strings');
    }

    /**
     * Notice when a grant that builds its own authorization code leaves out the resources that the user approved. The
     * access token would be valid everywhere.
     *
     * @param array<array-key, mixed> $payload
     *
     * @throws LogicException
     */
    private function assertCodeKeepsResources(array $payload, AuthorizationRequestInterface $authorizationRequest): void
    {
        $resources = $this->getAuthorizedResources($authorizationRequest);

        if ($resources !== [] && ($payload['resources'] ?? []) !== $resources) {
            throw new LogicException(
                'The authorization code must keep the resources of the authorization request. Add'
                . ' getAuthorizedResources() to its payload as `resources`'
            );
        }
    }

    /**
     * The same for a grant that issues an access token right away.
     *
     * @throws LogicException
     */
    private function assertTokenKeepsResources(
        AccessTokenEntityInterface $accessToken,
        AuthorizationRequestInterface $authorizationRequest
    ): void {
        $resources = $this->getAuthorizedResources($authorizationRequest);
        $issued = $accessToken instanceof ResourceRestrictedTokenInterface ? $accessToken->getResources() : [];

        if ($resources !== [] && ($issued === [] || array_diff($issued, $resources) !== [])) {
            throw new LogicException(
                'The access token must keep the resources of the authorization request. Issue it with'
                . ' issueResourceRestrictedAccessToken() and getAuthorizedResources()'
            );
        }
    }
}
