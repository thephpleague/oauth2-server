<?php

declare(strict_types=1);

namespace LeagueTests\Stubs;

use League\OAuth2\Server\AuthorizationValidators\BearerTokenValidatorInterface;
use League\OAuth2\Server\Entities\AccessTokenEntityInterface;
use League\OAuth2\Server\Exception\OAuthServerException;
use Psr\Http\Message\ServerRequestInterface;

use function time;

/**
 * Looks opaque access tokens up in a store, as an application would do in its database.
 */
class OpaqueTokenValidator implements BearerTokenValidatorInterface
{
    /**
     * @var array<string, AccessTokenEntityInterface>
     */
    private array $accessTokens = [];

    public function add(AccessTokenEntityInterface $accessToken): void
    {
        $this->accessTokens[$accessToken->toString()] = $accessToken;
    }

    /**
     * {@inheritdoc}
     */
    public function validateBearerToken(ServerRequestInterface $request, string $token): array
    {
        $accessToken = $this->accessTokens[$token] ?? throw OAuthServerException::accessDenied('Unknown access token');

        if ($accessToken->getExpiryDateTime()->getTimestamp() < time()) {
            throw OAuthServerException::accessDenied('Access token has expired');
        }

        return [
            'jti' => $accessToken->getIdentifier(),
            'client_id' => $accessToken->getClient()->getIdentifier(),
            'sub' => $accessToken->getUserIdentifier(),
            'exp' => $accessToken->getExpiryDateTime(),
        ];
    }
}
