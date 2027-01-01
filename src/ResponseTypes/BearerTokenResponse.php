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
use League\OAuth2\Server\Entities\DPoPClientEntityInterface;
use League\OAuth2\Server\Exception\OAuthServerException;
use LogicException;
use Psr\Http\Message\ResponseInterface;
use SensitiveParameter;

use function array_merge;
use function is_array;
use function json_decode;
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

    /**
     * {@inheritdoc}
     *
     * @throws OAuthServerException If the client must use DPoP and the grant did not check that
     * @throws LogicException       If the access token is not bound to the DPoP key of the client
     */
    public function setAccessToken(
        #[SensitiveParameter]
        AccessTokenEntityInterface $accessToken
    ): void {
        $keyThumbprint = self::getKeyThumbprint($accessToken);

        if ($this->dpopKeyThumbprint !== null && $this->dpopKeyThumbprint !== $keyThumbprint) {
            throw new LogicException('The grant did not bind the access token to the DPoP key of the client');
        }

        $client = $accessToken->getClient();

        if ($keyThumbprint === null && $client instanceof DPoPClientEntityInterface && $client->hasDPoPBoundAccessTokens()) {
            throw OAuthServerException::invalidDPoPProof('A DPoP proof is required');
        }

        parent::setAccessToken($accessToken);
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
     * {@inheritdoc}
     *
     * @throws LogicException Also if this is a refresh token that lost its DPoP binding
     */
    protected function encrypt(string $unencryptedData): string
    {
        $keyThumbprint = $this->getRefreshTokenBinding()['dpop_jkt'] ?? null;

        if ($keyThumbprint !== null) {
            $payload = json_decode($unencryptedData, true);

            if (
                is_array($payload)
                && isset($payload['refresh_token_id'])
                && ($payload['dpop_jkt'] ?? null) !== $keyThumbprint
            ) {
                throw new LogicException(
                    'The refresh token must be bound to the DPoP key. Add getRefreshTokenBinding() to its payload'
                );
            }
        }

        return parent::encrypt($unencryptedData);
    }

    /**
     * @return non-empty-string|null
     */
    private static function getKeyThumbprint(AccessTokenEntityInterface $accessToken): ?string
    {
        return $accessToken instanceof DPoPBoundTokenInterface ? $accessToken->getDPoPKeyThumbprint() : null;
    }

    /**
     * Get the token type that matches the binding of the access token. A subclass that builds its own response must use
     * it for the `token_type`.
     */
    protected function getTokenType(): string
    {
        return self::getKeyThumbprint($this->accessToken) === null ? 'Bearer' : 'DPoP';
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
