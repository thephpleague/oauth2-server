<?php

/**
 * @author      Alex Bilbie <hello@alexbilbie.com>
 * @copyright   Copyright (c) Alex Bilbie
 * @license     http://mit-license.org/
 *
 * @link        https://github.com/thephpleague/oauth2-server
 */

declare(strict_types=1);

namespace League\OAuth2\Server;

use DateInterval;
use Defuse\Crypto\Key;
use Error;
use InvalidArgumentException;
use League\OAuth2\Server\Entities\PushedAuthorizationRequestClientInterface;
use League\OAuth2\Server\EventEmitting\EmitterAwareInterface;
use League\OAuth2\Server\EventEmitting\EmitterAwarePolyfill;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\Grant\GrantTypeInterface;
use League\OAuth2\Server\Handlers\PushedAuthorizationRequestHandler;
use League\OAuth2\Server\Repositories\AccessTokenRepositoryInterface;
use League\OAuth2\Server\Repositories\ClientRepositoryInterface;
use League\OAuth2\Server\Repositories\PushedAuthorizationRequestRepositoryInterface;
use League\OAuth2\Server\Repositories\ScopeRepositoryInterface;
use League\OAuth2\Server\RequestTypes\AuthorizationRequestInterface;
use League\OAuth2\Server\RequestTypes\PushedAuthorizationRequestAwareInterface;
use League\OAuth2\Server\ResponseTypes\AbstractResponseType;
use League\OAuth2\Server\ResponseTypes\BearerTokenResponse;
use League\OAuth2\Server\ResponseTypes\ResponseTypeInterface;
use LogicException;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use SensitiveParameter;

class AuthorizationServer implements EmitterAwareInterface
{
    use EmitterAwarePolyfill;

    /**
     * @var GrantTypeInterface[]
     */
    protected array $enabledGrantTypes = [];

    /**
     * @var DateInterval[]
     */
    protected array $grantTypeAccessTokenTTL = [];

    protected CryptKeyInterface $privateKey;

    protected CryptKeyInterface $publicKey;

    protected ResponseTypeInterface $responseType;

    private string|Key $encryptionKey;

    private string $defaultScope = '';

    private bool $revokeRefreshTokens = true;

    private ?PushedAuthorizationRequestHandler $pushedAuthorizationRequestHandler = null;

    private bool $requirePushedAuthorizationRequests = false;

    /**
     * New server instance
     */
    public function __construct(
        private ClientRepositoryInterface $clientRepository,
        private AccessTokenRepositoryInterface $accessTokenRepository,
        private ScopeRepositoryInterface $scopeRepository,
        #[SensitiveParameter]
        CryptKeyInterface|string $privateKey,
        #[SensitiveParameter]
        Key|string $encryptionKey,
        ResponseTypeInterface|null $responseType = null
    ) {
        if ($privateKey instanceof CryptKeyInterface === false) {
            $privateKey = new CryptKey($privateKey);
        }

        $this->privateKey = $privateKey;
        $this->encryptionKey = $encryptionKey;

        if ($responseType === null) {
            $responseType = new BearerTokenResponse();
        } else {
            $responseType = clone $responseType;
        }

        $this->responseType = $responseType;
    }

    /**
     * Enable a grant type on the server
     */
    public function enableGrantType(GrantTypeInterface $grantType, DateInterval|null $accessTokenTTL = null): void
    {
        if ($accessTokenTTL === null) {
            $accessTokenTTL = new DateInterval('PT1H');
        }

        $grantType->setAccessTokenRepository($this->accessTokenRepository);
        $grantType->setClientRepository($this->clientRepository);
        $grantType->setScopeRepository($this->scopeRepository);
        $grantType->setDefaultScope($this->defaultScope);
        $grantType->setPrivateKey($this->privateKey);
        $grantType->setEmitter($this->getEmitter());
        $grantType->setEncryptionKey($this->encryptionKey);
        $grantType->revokeRefreshTokens($this->revokeRefreshTokens);

        $this->enabledGrantTypes[$grantType->getIdentifier()] = $grantType;
        $this->grantTypeAccessTokenTTL[$grantType->getIdentifier()] = $accessTokenTTL;
    }

    /**
     * Accept pushed authorization requests (RFC 9126)
     *
     * @param DateInterval|null $requestUriTTL How long a request URI can be used to open the authorization page, 5
     *                                         minutes by default. If users have to log in before
     *                                         validateAuthorizationRequest() is called, or if it is called again
     *                                         afterwards, this includes the time that takes. Requests have to be
     *                                         completed within another hour.
     *
     * @throws InvalidArgumentException If the lifetime is shorter than a second
     */
    public function enablePushedAuthorizationRequests(
        PushedAuthorizationRequestRepositoryInterface $repository,
        ?DateInterval $requestUriTTL = null
    ): void {
        $this->pushedAuthorizationRequestHandler = new PushedAuthorizationRequestHandler(
            $repository,
            $requestUriTTL ?? new DateInterval('PT5M')
        );
    }

    /**
     * Refuse authorization requests that were not pushed, for all clients
     *
     * To require it for some clients only, implement PushedAuthorizationRequestClientInterface on the client entity.
     */
    public function requirePushedAuthorizationRequests(bool $require = true): void
    {
        $this->requirePushedAuthorizationRequests = $require;
    }

    /**
     * Whether pushed authorization requests are accepted
     */
    public function supportsPushedAuthorizationRequests(): bool
    {
        return $this->pushedAuthorizationRequestHandler !== null;
    }

    /**
     * Whether all clients have to push their authorization requests
     */
    public function requiresPushedAuthorizationRequests(): bool
    {
        return $this->requirePushedAuthorizationRequests;
    }

    /**
     * Respond to a pushed authorization request (RFC 9126)
     *
     * The exceptions never contain a redirect: always return their response to the client.
     *
     * Limit the rate of this endpoint. Each request stores up to 64 KiB, and a public client is only identified, so anyone
     * who knows its identifier can send them.
     *
     * @throws OAuthServerException
     */
    public function respondToPushedAuthorizationRequest(ServerRequestInterface $request, ResponseInterface $response): ResponseInterface
    {
        return $this->getPushedAuthorizationRequestHandler()
            ->respondToRequest($request, $response, $this->enabledGrantTypes);
    }

    /**
     * Get the authorization request with the parameters that the client pushed
     *
     * Use this to read parameters that are not part of the AuthorizationRequest, such as `prompt` or `login_hint`.
     * Parameters in the query of a request with a `request_uri` are not authentic and must be ignored. A request without
     * a `request_uri` is returned unchanged. The result can be passed to validateAuthorizationRequest().
     *
     * @throws OAuthServerException
     */
    public function resolvePushedAuthorizationRequest(ServerRequestInterface $request): ServerRequestInterface
    {
        return $this->pushedAuthorizationRequestHandler?->restoreRequest($request) ?? $request;
    }

    /**
     * Validate an authorization request
     *
     * If the request was pushed (RFC 9126), this can be called repeatedly until the request URI expires. The request URI
     * is used up by completeAuthorizationRequest().
     *
     * @throws OAuthServerException
     */
    public function validateAuthorizationRequest(ServerRequestInterface $request): AuthorizationRequestInterface
    {
        $request = $this->resolvePushedAuthorizationRequest($request);
        $pushedRequestUri = PushedAuthorizationRequestHandler::getRequestUri($request);

        if ($pushedRequestUri === null && $this->requirePushedAuthorizationRequests) {
            throw $this->pushedAuthorizationRequestRequired();
        }

        if (!isset($request->getQueryParams()['response_type'])) {
            throw OAuthServerException::invalidRequest('response_type');
        }

        foreach ($this->enabledGrantTypes as $grantType) {
            if ($grantType->canRespondToAuthorizationRequest($request)) {
                $authRequest = $grantType->validateAuthorizationRequest($request);

                if ($pushedRequestUri !== null) {
                    PushedAuthorizationRequestHandler::requireRequestUriSupport($authRequest)
                        ->setPushedRequestUri($pushedRequestUri);
                } elseif ($this->clientRequiresPushedAuthorizationRequests($authRequest)) {
                    throw $this->pushedAuthorizationRequestRequired();
                }

                return $authRequest;
            }
        }

        throw OAuthServerException::unsupportedGrantType();
    }

    /**
     * Complete an authorization request
     *
     * This uses up the request URI of a pushed authorization request, whether the user approved or denied the request. It
     * is used up before anything is issued and stays used if completing the request fails after that, so the client then
     * has to push a new one. Only a missing user and a grant type that is not enabled are found out before.
     *
     * @throws OAuthServerException
     */
    public function completeAuthorizationRequest(
        AuthorizationRequestInterface $authRequest,
        ResponseInterface $response
    ): ResponseInterface {
        $pushedRequestUri = $authRequest instanceof PushedAuthorizationRequestAwareInterface
            ? $authRequest->getPushedRequestUri()
            : null;

        if ($pushedRequestUri !== null) {
            $this->assertCanBeCompleted($authRequest);
            $this->getPushedAuthorizationRequestHandler()->claimRequestUri($pushedRequestUri);
        } elseif (
            // Also checked here, in case the application lost the request URI between the two steps
            $this->requirePushedAuthorizationRequests
            || $this->clientRequiresPushedAuthorizationRequests($authRequest)
        ) {
            throw $this->pushedAuthorizationRequestRequired();
        }

        return $this->enabledGrantTypes[$authRequest->getGrantTypeId()]
            ->completeAuthorizationRequest($authRequest)
            ->generateHttpResponse($response);
    }

    /**
     * Respond to device authorization request
     *
     * @throws OAuthServerException
     */
    public function respondToDeviceAuthorizationRequest(ServerRequestInterface $request, ResponseInterface $response): ResponseInterface
    {
        foreach ($this->enabledGrantTypes as $grantType) {
            if ($grantType->canRespondToDeviceAuthorizationRequest($request)) {
                return $grantType
                    ->respondToDeviceAuthorizationRequest($request)
                    ->generateHttpResponse($response);
            }
        }

        throw OAuthServerException::unsupportedGrantType();
    }

    /**
     * Complete a device authorization request
     */
    public function completeDeviceAuthorizationRequest(string $deviceCode, string $userId, bool $userApproved): void
    {
        $this->enabledGrantTypes['urn:ietf:params:oauth:grant-type:device_code']
          ->completeDeviceAuthorizationRequest($deviceCode, $userId, $userApproved);
    }

    /**
     * Return an access token response.
     *
     * @throws OAuthServerException
     */
    public function respondToAccessTokenRequest(ServerRequestInterface $request, ResponseInterface $response): ResponseInterface
    {
        foreach ($this->enabledGrantTypes as $grantType) {
            if (!$grantType->canRespondToAccessTokenRequest($request)) {
                continue;
            }

            $tokenResponse = $grantType->respondToAccessTokenRequest(
                $request,
                $this->getResponseType(),
                $this->grantTypeAccessTokenTTL[$grantType->getIdentifier()]
            );

            return $tokenResponse->generateHttpResponse($response);
        }

        throw OAuthServerException::unsupportedGrantType();
    }

    /**
     * @throws LogicException If pushed authorization requests are not enabled
     */
    private function getPushedAuthorizationRequestHandler(): PushedAuthorizationRequestHandler
    {
        return $this->pushedAuthorizationRequestHandler
            ?? throw new LogicException('Call enablePushedAuthorizationRequests() to use pushed authorization requests');
    }

    /**
     * Find mistakes of the application before the request URI is used up, so that it can complete the request again.
     *
     * @throws LogicException
     */
    private function assertCanBeCompleted(AuthorizationRequestInterface $authRequest): void
    {
        if (!isset($this->enabledGrantTypes[$authRequest->getGrantTypeId()])) {
            throw new LogicException('The grant type of the authorization request is not enabled');
        }

        if ($authRequest->getUser() === null) {
            throw new LogicException('An instance of UserEntityInterface should be set on the AuthorizationRequest');
        }
    }

    private function clientRequiresPushedAuthorizationRequests(AuthorizationRequestInterface $authRequest): bool
    {
        try {
            $client = $authRequest->getClient();
        } catch (Error) {
            // A custom grant does not have to set the client
            return false;
        }

        return $client instanceof PushedAuthorizationRequestClientInterface
            && $client->requiresPushedAuthorizationRequests();
    }

    private function pushedAuthorizationRequestRequired(): OAuthServerException
    {
        return OAuthServerException::invalidRequest('request_uri', 'The authorization request must be pushed (RFC 9126)');
    }

    /**
     * Get the token type that grants will return in the HTTP response.
     */
    protected function getResponseType(): ResponseTypeInterface
    {
        $responseType = clone $this->responseType;

        if ($responseType instanceof AbstractResponseType) {
            $responseType->setPrivateKey($this->privateKey);
        }

        $responseType->setEncryptionKey($this->encryptionKey);

        return $responseType;
    }

    /**
     * Set the default scope for the authorization server.
     */
    public function setDefaultScope(string $defaultScope): void
    {
        $this->defaultScope = $defaultScope;
    }

    /**
     * Sets whether to revoke refresh tokens or not (for all grant types).
     */
    public function revokeRefreshTokens(bool $revokeRefreshTokens): void
    {
        $this->revokeRefreshTokens = $revokeRefreshTokens;
    }
}
