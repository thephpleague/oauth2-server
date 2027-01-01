<?php

/**
 * @author      Alex Bilbie <hello@alexbilbie.com>
 * @copyright   Copyright (c) Alex Bilbie
 * @license     http://mit-license.org/
 *
 * @link        https://github.com/thephpleague/oauth2-server
 */

declare(strict_types=1);

namespace League\OAuth2\Server\Middleware;

use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\ResourceServer;
use Psr\Http\Message\ResponseFactoryInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\MiddlewareInterface;
use Psr\Http\Server\RequestHandlerInterface;

/**
 * PSR-15 middleware that only lets requests with a valid access token through to the handler.
 *
 * It answers other requests with the error response of the resource server. The handler gets the request with the
 * attributes that the resource server adds, such as oauth_user_id and oauth_scopes. It still has to check whether these
 * are enough for what the request wants to do.
 *
 * Exceptions of the handler are not caught, not even an OAuthServerException. It may come from something other than the
 * access token of this request, and the error handling of the application has to see it. If a handler denies access with
 * an OAuthServerException, for example because the token lacks a scope, it should return the response itself:
 *
 *     return $exception->generateHttpResponse($responseFactory->createResponse());
 *
 * If handlers throw it instead, add a middleware for it between this one and the handlers. Without either, the client
 * gets the general error response of the application, typically a 500, and not the OAuth error and its headers.
 */
class ResourceServerRequestMiddleware implements MiddlewareInterface
{
    public function __construct(
        private ResourceServer $server,
        private ResponseFactoryInterface $responseFactory
    ) {
    }

    /**
     * {@inheritdoc}
     */
    public function process(ServerRequestInterface $request, RequestHandlerInterface $handler): ResponseInterface
    {
        try {
            $request = $this->server->validateAuthenticatedRequest($request);
        } catch (OAuthServerException $exception) {
            return $exception->generateHttpResponse($this->responseFactory->createResponse());
        }

        // This must stay outside of the try block, which is only for errors of the validation
        return $handler->handle($request);
    }
}
