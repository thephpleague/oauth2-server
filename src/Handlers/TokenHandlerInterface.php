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

use Defuse\Crypto\Key;
use League\OAuth2\Server\CryptKeyInterface;
use League\OAuth2\Server\EventEmitting\EmitterAwareInterface;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\Repositories\AccessTokenRepositoryInterface;
use League\OAuth2\Server\Repositories\ClientRepositoryInterface;
use League\OAuth2\Server\Repositories\RefreshTokenRepositoryInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use SensitiveParameter;

interface TokenHandlerInterface extends EmitterAwareInterface
{
    /**
     * @throws OAuthServerException
     */
    public function respondToRequest(ServerRequestInterface $request, ResponseInterface $response): ResponseInterface;

    public function setClientRepository(ClientRepositoryInterface $clientRepository): void;

    public function setAccessTokenRepository(AccessTokenRepositoryInterface $accessTokenRepository): void;

    public function setRefreshTokenRepository(RefreshTokenRepositoryInterface $refreshTokenRepository): void;

    public function setPublicKey(CryptKeyInterface $publicKey): void;

    public function setEncryptionKey(#[SensitiveParameter] Key|string|null $key = null): void;
}
