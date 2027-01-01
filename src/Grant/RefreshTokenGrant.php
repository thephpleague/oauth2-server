<?php

/**
 * OAuth 2.0 Refresh token grant.
 *
 * @author      Alex Bilbie <hello@alexbilbie.com>
 * @copyright   Copyright (c) Alex Bilbie
 * @license     http://mit-license.org/
 *
 * @link        https://github.com/thephpleague/oauth2-server
 */

declare(strict_types=1);

namespace League\OAuth2\Server\Grant;

use DateInterval;
use Exception;
use League\OAuth2\Server\Entities\AccessTokenEntityInterface;
use League\OAuth2\Server\Entities\MayActTokenInterface;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\Repositories\RefreshTokenRepositoryInterface;
use League\OAuth2\Server\RequestAccessTokenEvent;
use League\OAuth2\Server\RequestEvent;
use League\OAuth2\Server\RequestRefreshTokenEvent;
use League\OAuth2\Server\ResponseTypes\ResponseTypeInterface;
use LogicException;
use Psr\Http\Message\ServerRequestInterface;

use function implode;
use function in_array;
use function is_array;
use function json_decode;
use function time;

/**
 * Refresh token grant.
 */
class RefreshTokenGrant extends AbstractGrant
{
    /**
     * The `may_act` claim of the refresh token that is being used. See {@see prepareAccessToken()}
     *
     * @var array<array-key, mixed>|null
     */
    private ?array $mayAct = null;

    public function __construct(RefreshTokenRepositoryInterface $refreshTokenRepository)
    {
        $this->setRefreshTokenRepository($refreshTokenRepository);

        $this->refreshTokenTTL = new DateInterval('P1M');
    }

    /**
     * {@inheritdoc}
     */
    public function respondToAccessTokenRequest(
        ServerRequestInterface $request,
        ResponseTypeInterface $responseType,
        DateInterval $accessTokenTTL
    ): ResponseTypeInterface {
        // Validate request
        $client = $this->validateClient($request);
        $oldRefreshToken = $this->validateOldRefreshToken($request, $client->getIdentifier());

        $scopes = $this->validateScopes(
            $this->getRequestParameter(
                'scope',
                $request,
                implode(self::SCOPE_DELIMITER_STRING, $oldRefreshToken['scopes'])
            )
        );

        // The OAuth spec says that a refreshed access token can have the original scopes or fewer so ensure
        // the request doesn't include any new scopes
        foreach ($scopes as $scope) {
            if (in_array($scope->getIdentifier(), $oldRefreshToken['scopes'], true) === false) {
                throw OAuthServerException::invalidScope($scope->getIdentifier());
            }
        }

        $userId = $oldRefreshToken['user_id'];
        if (is_int($userId)) {
            $userId = (string) $userId;
        }

        $scopes = $this->scopeRepository->finalizeScopes($scopes, $this->getIdentifier(), $client, $userId);

        $this->mayAct = $this->extractMayAct($oldRefreshToken);

        if ($this->mayAct !== null) {
            // Find out now if the new access token cannot have the claim, or the client would lose its old tokens
            $this->requireMayActSupport($this->accessTokenRepository->getNewToken($client, $scopes, $userId));
        }

        // Expire old tokens
        $this->accessTokenRepository->revokeAccessToken($oldRefreshToken['access_token_id']);
        if ($this->revokeRefreshTokens) {
            $this->refreshTokenRepository->revokeRefreshToken($oldRefreshToken['refresh_token_id']);
        }

        // Issue and persist new access token
        $accessToken = $this->issueAccessToken($accessTokenTTL, $client, $userId, $scopes);
        $this->assertMayActIsKept($accessToken);
        $this->getEmitter()->emit(new RequestAccessTokenEvent(RequestEvent::ACCESS_TOKEN_ISSUED, $request, $accessToken));
        $responseType->setAccessToken($accessToken);

        // Issue and persist new refresh token if given
        $refreshToken = $this->issueRefreshToken($accessToken);

        if ($refreshToken !== null) {
            $this->getEmitter()->emit(new RequestRefreshTokenEvent(RequestEvent::REFRESH_TOKEN_ISSUED, $request, $refreshToken));
            $responseType->setRefreshToken($refreshToken);
        }

        return $responseType;
    }

    /**
     * @param array<string, mixed> $refreshTokenData
     *
     * @throws OAuthServerException
     *
     * @return array<array-key, mixed>|null
     */
    private function extractMayAct(array $refreshTokenData): ?array
    {
        $mayAct = $refreshTokenData['may_act'] ?? null;

        return $mayAct === null || is_array($mayAct)
            ? $mayAct
            : throw OAuthServerException::invalidRefreshToken('Refresh token malformed');
    }

    /**
     * @throws LogicException
     */
    private function assertMayActIsKept(AccessTokenEntityInterface $accessToken): void
    {
        if ($this->mayAct !== null && $this->requireMayActSupport($accessToken)->getMayAct() === null) {
            throw new LogicException(
                'The access token lost the `may_act` claim. An override of issueAccessToken() or prepareAccessToken() must'
                . ' call the parent method'
            );
        }
    }

    /**
     * {@inheritdoc}
     *
     * The new access token keeps the `may_act` claim (RFC 8693, section 4.4). Without it, parties that the claim does not
     * name could exchange the token. An application that wants another claim after a refresh can set it in an override.
     *
     * @throws LogicException When the access token entity does not support the claim
     */
    protected function prepareAccessToken(AccessTokenEntityInterface $accessToken): void
    {
        parent::prepareAccessToken($accessToken);

        if ($this->mayAct !== null) {
            $this->requireMayActSupport($accessToken)->setMayAct($this->mayAct);
        }
    }

    private function requireMayActSupport(AccessTokenEntityInterface $accessToken): MayActTokenInterface
    {
        return $accessToken instanceof MayActTokenInterface ? $accessToken : throw new LogicException(
            'The access token entity must implement ' . MayActTokenInterface::class
            . ' to keep the `may_act` claim of the refresh token'
        );
    }

    /**
     * @throws OAuthServerException
     *
     * @return array<string, mixed>
     */
    protected function validateOldRefreshToken(ServerRequestInterface $request, string $clientId): array
    {
        $encryptedRefreshToken = $this->getRequestParameter('refresh_token', $request)
            ?? throw OAuthServerException::invalidRequest('refresh_token');

        // Validate refresh token
        try {
            $refreshToken = $this->decrypt($encryptedRefreshToken);
        } catch (Exception $e) {
            throw OAuthServerException::invalidRefreshToken('Cannot decrypt the refresh token', $e);
        }

        $refreshTokenData = json_decode($refreshToken, true);
        if ($refreshTokenData['client_id'] !== $clientId) {
            $this->getEmitter()->emit(new RequestEvent(RequestEvent::REFRESH_TOKEN_CLIENT_FAILED, $request));
            throw OAuthServerException::invalidRefreshToken('Token is not linked to client');
        }

        if ($refreshTokenData['expire_time'] < time()) {
            throw OAuthServerException::invalidRefreshToken('Token has expired');
        }

        if ($this->refreshTokenRepository->isRefreshTokenRevoked($refreshTokenData['refresh_token_id']) === true) {
            throw OAuthServerException::invalidRefreshToken('Token has been revoked');
        }

        return $refreshTokenData;
    }

    /**
     * {@inheritdoc}
     */
    public function getIdentifier(): string
    {
        return 'refresh_token';
    }
}
