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

use DateInterval;
use League\OAuth2\Server\AuthorizationValidators\BearerTokenValidator;
use League\OAuth2\Server\AuthorizationValidators\BearerTokenValidatorInterface;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\RequestEvent;
use LogicException;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;

use function is_string;

/**
 * Token revocation endpoint (RFC 7009).
 *
 * Confidential clients must authenticate; public clients identify themselves with their client_id
 * (sections 2.1 and 5). Clients can only revoke tokens that were issued to them.
 *
 * A token that is invalid or already revoked gets the same empty 200 response as a token that is revoked now
 * (section 2.2). So does a token that was issued to another client, which is not revoked. This deliberately
 * deviates from section 2.1, which has the server refuse the request and inform the client: an error would
 * tell the caller that the token it found or guessed is genuine.
 *
 * Failures of the repositories are not caught: the application must turn them into a 5xx response,
 * preferably a 503, so that the client knows that the token still exists (section 2.2.1).
 *
 * RefreshTokenRepositoryInterface::isRefreshTokenRevoked() is never called here, because some
 * implementations treat that call as a redemption of the token. revokeRefreshToken() and
 * revokeAccessToken() may therefore be called for a token that is already revoked or expired. This also
 * lets a client retry a revocation that failed halfway.
 */
class TokenRevocationHandler extends AbstractTokenHandler
{
    /**
     * {@inheritdoc}
     */
    public function respondToRequest(ServerRequestInterface $request, ResponseInterface $response): ResponseInterface
    {
        $client = $this->validateClient($request);
        $token = $this->resolveToken($request);

        if ($token !== null) {
            if ($this->isIssuedTo($client, $token['data'])) {
                $this->revokeToken($token['type'], $token['data']);
            } elseif ($token['type'] === 'refresh_token') {
                $this->getEmitter()->emit(new RequestEvent(RequestEvent::REFRESH_TOKEN_CLIENT_FAILED, $request));
            }
        }

        return $response
            ->withStatus(200)
            ->withHeader('cache-control', 'no-store');
    }

    /**
     * The validity period is not enforced, by means of a leeway that exceeds any. A resource server may have a
     * leeway or a clock that differs from ours, and would still accept a token that looks expired or not yet
     * valid here. The client would be told that it is revoked. A validator set with setBearerTokenValidator()
     * should accept such tokens too. This does not affect introspection, which checks the validity period itself.
     */
    protected function createBearerTokenValidator(): BearerTokenValidatorInterface
    {
        return new BearerTokenValidator($this->accessTokenRepository, new DateInterval('P100Y'));
    }

    /**
     * @param non-empty-string               $tokenType
     * @param array<non-empty-string, mixed> $tokenData
     *
     * @throws OAuthServerException
     */
    private function revokeToken(string $tokenType, array $tokenData): void
    {
        switch ($tokenType) {
            case 'refresh_token':
                $this->refreshTokenRepository->revokeRefreshToken($tokenData['refresh_token_id']);
                // The access token based on the same grant SHOULD be invalidated too (RFC 7009, section 2.1)
                $this->accessTokenRepository->revokeAccessToken($tokenData['access_token_id']);
                break;
            case 'access_token':
                $tokenId = $tokenData['jti'] ?? null;

                if (!is_string($tokenId)) {
                    throw new LogicException('The bearer token validator did not return the "jti" of the access token');
                }

                $this->accessTokenRepository->revokeAccessToken($tokenId);
                break;
            default:
                throw OAuthServerException::unsupportedTokenType();
        }
    }
}
