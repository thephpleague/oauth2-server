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
use League\OAuth2\Server\Entities\DPoPBoundTokenInterface;
use LogicException;
use Psr\Http\Message\ResponseInterface;
use SensitiveParameter;

use function array_merge;
use function json_encode;
use function time;

class BearerTokenResponse extends AbstractResponseType implements DPoPResponseTypeInterface
{
    /**
     * @var non-empty-string|null
     */
    private ?string $dpopKeyThumbprint = null;

    /**
     * {@inheritdoc}
     */
    public function setDPoPKeyThumbprint(string $keyThumbprint): void
    {
        $this->dpopKeyThumbprint = $keyThumbprint;
    }

    public function generateHttpResponse(ResponseInterface $response): ResponseInterface
    {
        $expireDateTime = $this->accessToken->getExpiryDateTime()->getTimestamp();

        $responseParams = [
            'token_type'   => $this->getTokenType(),
            'expires_in'   => $expireDateTime - time(),
            'access_token' => $this->accessToken->toString(),
        ];

        if (isset($this->refreshToken)) {
            $refreshTokenPayload = json_encode([
                    ...$this->getRefreshTokenBinding(),
                    'client_id'        => $this->accessToken->getClient()->getIdentifier(),
                    'refresh_token_id' => $this->refreshToken->getIdentifier(),
                    'access_token_id'  => $this->accessToken->getIdentifier(),
                    'scopes'           => $this->accessToken->getScopes(),
                    'user_id'          => $this->accessToken->getUserIdentifier(),
                    'expire_time'      => $this->refreshToken->getExpiryDateTime()->getTimestamp(),
            ]);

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
     * Get the token type that matches the binding of the access token.
     *
     * @throws LogicException If the access token is not bound to the DPoP key of the client
     */
    private function getTokenType(): string
    {
        $keyThumbprint = $this->accessToken instanceof DPoPBoundTokenInterface
            ? $this->accessToken->getDPoPKeyThumbprint()
            : null;

        if ($this->dpopKeyThumbprint !== null && $this->dpopKeyThumbprint !== $keyThumbprint) {
            throw new LogicException('The grant did not bind the access token to the DPoP key of the client');
        }

        return $keyThumbprint === null ? 'Bearer' : 'DPoP';
    }

    /**
     * Get the member that binds the refresh token to the DPoP key. A subclass that builds its own refresh token payload
     * must add it.
     *
     * The refresh tokens of confidential clients are not bound. They are only of use to the authenticated client, which
     * can then change its key (RFC 9449, section 5).
     *
     * @return array{dpop_jkt?: non-empty-string}
     */
    protected function getRefreshTokenBinding(): array
    {
        return $this->dpopKeyThumbprint === null || $this->accessToken->getClient()->isConfidential()
            ? []
            : ['dpop_jkt' => $this->dpopKeyThumbprint];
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
