<?php

/**
 * @author      Hafez Divandari <hafezdivandari@gmail.com>
 * @copyright   Copyright (c) Alex Bilbie
 * @license     http://mit-license.org/
 *
 * @link        https://github.com/thephpleague/oauth2-server
 */

declare(strict_types=1);

namespace League\OAuth2\Server;

use Defuse\Crypto\Key;
use League\OAuth2\Server\EventEmitting\EmitterAwareInterface;
use League\OAuth2\Server\EventEmitting\EmitterAwarePolyfill;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\Handlers\TokenHandlerInterface;
use League\OAuth2\Server\Handlers\TokenIntrospectionHandler;
use League\OAuth2\Server\Handlers\TokenRevocationHandler;
use League\OAuth2\Server\Repositories\AccessTokenRepositoryInterface;
use League\OAuth2\Server\Repositories\ClientRepositoryInterface;
use League\OAuth2\Server\Repositories\RefreshTokenRepositoryInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use SensitiveParameter;

/**
 * Serves the token revocation (RFC 7009) and token introspection (RFC 7662) endpoints.
 *
 * Clients authenticate as they do at the token endpoint, except that no grant type is involved:
 * ClientRepositoryInterface::validateClient() is called with null as the grant type.
 *
 * Use a key pair for one issuer only. Every access token that was signed with the private key is taken for one of this
 * server, and an "iss" claim is not checked. If several issuers, for example the tenants of one installation, share the
 * key pair, introspection reports the tokens of the others as active, unless the access token repository treats unknown
 * identifiers as revoked.
 */
class TokenServer implements EmitterAwareInterface
{
    use EmitterAwarePolyfill;

    private CryptKeyInterface $publicKey;

    private ?TokenHandlerInterface $tokenRevocationHandler = null;

    private ?TokenHandlerInterface $tokenIntrospectionHandler = null;

    public function __construct(
        private ClientRepositoryInterface $clientRepository,
        private AccessTokenRepositoryInterface $accessTokenRepository,
        private RefreshTokenRepositoryInterface $refreshTokenRepository,
        CryptKeyInterface|string $publicKey,
        #[SensitiveParameter]
        private Key|string $encryptionKey
    ) {
        if ($publicKey instanceof CryptKeyInterface === false) {
            $publicKey = new CryptKey($publicKey);
        }

        $this->publicKey = $publicKey;
    }

    public function setTokenRevocationHandler(TokenHandlerInterface $handler): void
    {
        $this->tokenRevocationHandler = $handler;
    }

    public function setTokenIntrospectionHandler(TokenHandlerInterface $handler): void
    {
        $this->tokenIntrospectionHandler = $handler;
    }

    protected function getTokenRevocationHandler(): TokenHandlerInterface
    {
        return $this->configureHandler($this->tokenRevocationHandler ??= new TokenRevocationHandler());
    }

    protected function getTokenIntrospectionHandler(): TokenHandlerInterface
    {
        return $this->configureHandler($this->tokenIntrospectionHandler ??= new TokenIntrospectionHandler());
    }

    private function configureHandler(TokenHandlerInterface $handler): TokenHandlerInterface
    {
        $handler->setClientRepository($this->clientRepository);
        $handler->setAccessTokenRepository($this->accessTokenRepository);
        $handler->setRefreshTokenRepository($this->refreshTokenRepository);
        $handler->setPublicKey($this->publicKey);
        $handler->setEmitter($this->getEmitter());
        $handler->setEncryptionKey($this->encryptionKey);

        return $handler;
    }

    /**
     * Respond to a token revocation request (RFC 7009).
     *
     * @throws OAuthServerException
     */
    public function respondToTokenRevocationRequest(
        ServerRequestInterface $request,
        ResponseInterface $response
    ): ResponseInterface {
        return $this->getTokenRevocationHandler()->respondToRequest($request, $response);
    }

    /**
     * Respond to a token introspection request (RFC 7662).
     *
     * @throws OAuthServerException
     */
    public function respondToTokenIntrospectionRequest(
        ServerRequestInterface $request,
        ResponseInterface $response
    ): ResponseInterface {
        return $this->getTokenIntrospectionHandler()->respondToRequest($request, $response);
    }
}
