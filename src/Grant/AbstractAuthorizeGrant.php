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

use League\OAuth2\Server\Entities\ClientEntityInterface;
use League\OAuth2\Server\Entities\ScopeEntityInterface;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\RequestTypes\AuthorizationRequest;
use League\OAuth2\Server\RequestTypes\AuthorizationRequestInterface;
use League\OAuth2\Server\RequestTypes\ResourceIndicatorAwareInterface;
use LogicException;
use Psr\Http\Message\ServerRequestInterface;

use function http_build_query;

abstract class AbstractAuthorizeGrant extends AbstractGrant
{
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
     * @throws LogicException When the authorization request implementation cannot carry the resources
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
     * The resources to grant when the authorization request is completed.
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
}
