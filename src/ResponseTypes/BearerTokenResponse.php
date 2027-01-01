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
use League\OAuth2\Server\Entities\MayActTokenInterface;
use League\OAuth2\Server\Entities\ScopeEntityInterface;
use LogicException;
use Psr\Http\Message\ResponseInterface;
use SensitiveParameter;

use function array_map;
use function array_merge;
use function implode;
use function is_array;
use function json_decode;
use function json_encode;
use function time;

class BearerTokenResponse extends AbstractResponseType implements IssuedTokenTypeAwareInterface
{
    private ?string $issuedTokenType = null;

    /**
     * {@inheritdoc}
     */
    public function setIssuedTokenType(string $issuedTokenType): void
    {
        $this->issuedTokenType = $issuedTokenType;
    }

    /**
     * Get the `issued_token_type` of a token exchange. A subclass that builds its own response must add it and the scope,
     * if it is not null (RFC 8693, section 2.2.1).
     */
    protected function getIssuedTokenType(): ?string
    {
        return $this->issuedTokenType;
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
            $refreshTokenPayload = json_encode([
                    'client_id'        => $this->accessToken->getClient()->getIdentifier(),
                    'refresh_token_id' => $this->refreshToken->getIdentifier(),
                    'access_token_id'  => $this->accessToken->getIdentifier(),
                    'scopes'           => $this->accessToken->getScopes(),
                    'user_id'          => $this->accessToken->getUserIdentifier(),
                    'expire_time'      => $this->refreshToken->getExpiryDateTime()->getTimestamp(),
                    ...$this->getRefreshTokenMayAct(),
            ]);

            if ($refreshTokenPayload === false) {
                throw new LogicException('Error encountered JSON encoding the refresh token payload');
            }

            $responseParams['refresh_token'] = $this->encrypt($refreshTokenPayload);
        }

        if ($this->issuedTokenType !== null) {
            $responseParams['issued_token_type'] = $this->issuedTokenType;

            $scopes = array_map(
                static fn (ScopeEntityInterface $scope): string => $scope->getIdentifier(),
                $this->accessToken->getScopes()
            );

            if ($scopes !== []) {
                $responseParams['scope'] = implode(' ', $scopes);
            }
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
     * The member of the refresh token that holds the `may_act` claim of the access token, so that the next access token
     * gets it too (RFC 8693, section 4.4). A subclass that builds its own refresh token payload must add it. Otherwise a
     * LogicException is thrown, because parties that the claim does not name could exchange the next access token.
     *
     * @return array{may_act?: array<array-key, mixed>}
     */
    protected function getRefreshTokenMayAct(): array
    {
        $mayAct = $this->accessToken instanceof MayActTokenInterface ? $this->accessToken->getMayAct() : null;

        return $mayAct === null ? [] : ['may_act' => $mayAct];
    }

    /**
     * {@inheritdoc}
     *
     * @throws LogicException Also if this is a refresh token that lost the `may_act` claim
     */
    protected function encrypt(string $unencryptedData): string
    {
        if ($this->getRefreshTokenMayAct() !== []) {
            $payload = json_decode($unencryptedData, true);

            if (is_array($payload) && isset($payload['refresh_token_id']) && !isset($payload['may_act'])) {
                throw new LogicException(
                    'The refresh token must keep the `may_act` claim. Add getRefreshTokenMayAct() to its payload'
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
