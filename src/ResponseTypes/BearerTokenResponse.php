<?php

/**
 * OAuth 2.0 Bearer Token Response.
 *
 * @author      Alex Bilbie <hello@alexbilbie.com>
 * @copyright   Copyright (c) Alex Bilbie
 * @license     http://mit-license.org/
 *
 * @link        https://github.com/thephpleague/oauth2-server
 */

declare(strict_types=1);

namespace League\OAuth2\Server\ResponseTypes;

use League\OAuth2\Server\Entities\AccessTokenEntityInterface;
use League\OAuth2\Server\Entities\ResourceRestrictedTokenInterface;
use LogicException;
use Psr\Http\Message\ResponseInterface;
use SensitiveParameter;

use function array_merge;
use function is_array;
use function json_decode;
use function json_encode;
use function time;

class BearerTokenResponse extends AbstractResponseType implements GrantedResourcesAwareInterface
{
    /**
     * @var list<non-empty-string>|null
     */
    private ?array $grantedResources = null;

    /**
     * {@inheritdoc}
     */
    public function setGrantedResources(array $resources): void
    {
        $this->grantedResources = $resources;
    }

    public function generateHttpResponse(ResponseInterface $response): ResponseInterface
    {
        $expireDateTime = $this->accessToken->getExpiryDateTime()->getTimestamp();

        $responseParams = [
            'token_type'   => 'Bearer',
            'expires_in'   => $expireDateTime - time(),
            'access_token' => $this->accessToken->toString(),
        ];

        if (isset($this->refreshToken)) {
            $refreshTokenPayload = [
                    'client_id'        => $this->accessToken->getClient()->getIdentifier(),
                    'refresh_token_id' => $this->refreshToken->getIdentifier(),
                    'access_token_id'  => $this->accessToken->getIdentifier(),
                    'scopes'           => $this->accessToken->getScopes(),
                    'user_id'          => $this->accessToken->getUserIdentifier(),
                    'expire_time'      => $this->refreshToken->getExpiryDateTime()->getTimestamp(),
            ];

            $resources = $this->getRefreshTokenResources();

            if ($resources !== []) {
                $refreshTokenPayload['resources'] = $resources;
            }

            $refreshTokenPayload = json_encode($refreshTokenPayload);

            if ($refreshTokenPayload === false) {
                throw new LogicException('Error encountered JSON encoding the refresh token payload');
            }

            $responseParams['refresh_token'] = $this->encrypt($refreshTokenPayload);
        }

        $responseParams = json_encode(array_merge($this->getExtraParams($this->accessToken), $responseParams));

        if ($responseParams === false) {
            throw new LogicException('Error encountered JSON encoding response parameters');
        }

        $response = $response
            ->withStatus(200)
            ->withHeader('pragma', 'no-cache')
            ->withHeader('cache-control', 'no-store')
            ->withHeader('content-type', 'application/json; charset=UTF-8');

        $response->getBody()->write($responseParams);

        return $response;
    }

    /**
     * The resources to store in the refresh token. A subclass that builds its
     * own refresh token payload must add them as `resources` unless the list is
     * empty. Otherwise a LogicException is thrown, because the next access token
     * would not be restricted.
     *
     * A custom grant may restrict the access token without handing over the
     * granted resources. The refresh token must not be wider then.
     *
     * @return list<non-empty-string>
     */
    protected function getRefreshTokenResources(): array
    {
        if ($this->grantedResources !== null) {
            return $this->grantedResources;
        }

        return $this->accessToken instanceof ResourceRestrictedTokenInterface ? $this->accessToken->getResources() : [];
    }

    /**
     * {@inheritdoc}
     *
     * @throws LogicException Also if this is a refresh token that lost its resources
     */
    protected function encrypt(string $unencryptedData): string
    {
        $payload = json_decode($unencryptedData, true);

        if (is_array($payload) && isset($payload['refresh_token_id'])) {
            $resources = $this->getRefreshTokenResources();

            if ($resources !== [] && ($payload['resources'] ?? []) !== $resources) {
                throw new LogicException(
                    'The refresh token must keep the resources of the grant. Add getRefreshTokenResources() to its'
                    . ' payload as `resources`'
                );
            }
        }

        return parent::encrypt($unencryptedData);
    }

    /**
     * Add custom fields to your Bearer Token response here, then override
     * AuthorizationServer::getResponseType() to pull in your version of
     * this class rather than the default.
     *
     * @return array<array-key,mixed>
     */
    protected function getExtraParams(
        #[SensitiveParameter]
        AccessTokenEntityInterface $accessToken
    ): array {
        return [];
    }
}
