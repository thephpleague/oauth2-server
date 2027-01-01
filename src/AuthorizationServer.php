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

use Closure;
use DateInterval;
use Defuse\Crypto\Key;
use Error;
use League\OAuth2\Server\DPoP\DPoPProof;
use League\OAuth2\Server\DPoP\DPoPProofValidator;
use League\OAuth2\Server\Entities\DPoPClientEntityInterface;
use League\OAuth2\Server\EventEmitting\EmitterAwareInterface;
use League\OAuth2\Server\EventEmitting\EmitterAwarePolyfill;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\Grant\DPoPGrantTypeInterface;
use League\OAuth2\Server\Grant\GrantTypeInterface;
use League\OAuth2\Server\Repositories\AccessTokenRepositoryInterface;
use League\OAuth2\Server\Repositories\ClientRepositoryInterface;
use League\OAuth2\Server\Repositories\ScopeRepositoryInterface;
use League\OAuth2\Server\RequestTypes\AuthorizationRequestInterface;
use League\OAuth2\Server\RequestTypes\DPoPAuthorizationRequestInterface;
use League\OAuth2\Server\ResponseTypes\AbstractResponseType;
use League\OAuth2\Server\ResponseTypes\BearerTokenResponse;
use League\OAuth2\Server\ResponseTypes\DPoPResponseTypeInterface;
use League\OAuth2\Server\ResponseTypes\ResponseTypeInterface;
use LogicException;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use SensitiveParameter;

use function is_array;
use function is_string;
use function json_decode;
use function strcasecmp;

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

    private ?DPoPProofValidator $dpopProofValidator = null;

    private bool $dpopRequired = false;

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
     * Validate an authorization request
     *
     * @throws OAuthServerException
     */
    public function validateAuthorizationRequest(ServerRequestInterface $request): AuthorizationRequestInterface
    {
        if (!isset($request->getQueryParams()['response_type'])) {
            throw OAuthServerException::invalidRequest('response_type');
        }

        foreach ($this->enabledGrantTypes as $grantType) {
            if ($grantType->canRespondToAuthorizationRequest($request)) {
                $authRequest = $this->withDPoP($grantType)->validateAuthorizationRequest($request);
                $this->assertDPoPParameterIsKept($request, $authRequest);
                $this->assertDPoPClientIsSupported($grantType, $authRequest);

                return $authRequest;
            }
        }

        throw OAuthServerException::unsupportedGrantType();
    }

    /**
     * Complete an authorization request
     */
    public function completeAuthorizationRequest(
        AuthorizationRequestInterface $authRequest,
        ResponseInterface $response
    ): ResponseInterface {
        $grantType = $this->enabledGrantTypes[$authRequest->getGrantTypeId()];
        $this->assertDPoPClientIsSupported($grantType, $authRequest);

        return $this->withDPoP($grantType, self::getDPoPKeyThumbprint($authRequest))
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

            $responseType = $this->getResponseType();
            $accessTokenTTL = $this->grantTypeAccessTokenTTL[$grantType->getIdentifier()];
            $dpopProof = $this->checkDPoPProof($request);

            if ($dpopProof === null) {
                return $grantType
                    ->respondToAccessTokenRequest($request, $responseType, $accessTokenTTL)
                    ->generateHttpResponse($response);
            }

            $claimProof = $this->createDPoPProofClaim($dpopProof);
            $grantType = $this->withDPoP($grantType, $dpopProof->keyThumbprint, $claimProof);
            $this->setDPoPKeyThumbprint($responseType, $dpopProof);
            $tokenResponse = $grantType->respondToAccessTokenRequest($request, $responseType, $accessTokenTTL);

            // In case the grant has not done it. A proof must never be accepted without this
            $claimProof();

            $response = $tokenResponse->generateHttpResponse($response);
            $this->assertDPoPTokenType($response);

            return $this->addDPoPNonce($response, $dpopProof);
        }

        throw OAuthServerException::unsupportedGrantType();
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

    /**
     * Enable DPoP (RFC 9449). Clients that send a DPoP proof to the token endpoint then get access tokens that are
     * bound to their key, which requires an access token entity that implements DPoPBoundTokenInterface. Refresh tokens
     * of public clients are bound to the key too, and the `dpop_jkt` parameter of an authorization request binds the
     * authorization code.
     *
     * @param bool $required Whether to reject token requests without a DPoP proof, and grants that issue tokens without
     *                       one, such as the implicit grant. To require it from some clients only, implement
     *                       DPoPClientEntityInterface
     */
    public function enableDPoP(DPoPProofValidator $proofValidator, bool $required = false): void
    {
        $this->dpopProofValidator = $proofValidator;
        $this->dpopRequired = $required;
    }

    /**
     * Get the validator for the DPoP proofs of clients. Null if DPoP is not enabled.
     */
    public function getDPoPProofValidator(): ?DPoPProofValidator
    {
        return $this->dpopProofValidator;
    }

    /**
     * Check the proof without using it up. That is left to the grant, which knows when the client is authenticated:
     * otherwise anyone could fill the storage.
     *
     * @throws OAuthServerException
     */
    private function checkDPoPProof(ServerRequestInterface $request): ?DPoPProof
    {
        if ($this->dpopProofValidator === null) {
            return null;
        }

        if (!$request->hasHeader('DPoP')) {
            return $this->dpopRequired
                ? throw OAuthServerException::invalidDPoPProof('A DPoP proof is required')
                : null;
        }

        return $this->dpopProofValidator->check($request);
    }

    /**
     * @return Closure(): void Uses up the proof on the first successful call
     */
    private function createDPoPProofClaim(DPoPProof $dpopProof): Closure
    {
        $proofValidator = $this->dpopProofValidator ?? throw new LogicException('DPoP is not enabled');
        $claimed = false;

        return static function () use ($proofValidator, $dpopProof, &$claimed): void {
            if ($claimed === false) {
                $proofValidator->claim($dpopProof);
                $claimed = true;
            }
        };
    }

    /**
     * @param non-empty-string|null  $keyThumbprint
     * @param (Closure(): void)|null $claimProof
     */
    private function withDPoP(
        GrantTypeInterface $grantType,
        ?string $keyThumbprint = null,
        ?Closure $claimProof = null
    ): GrantTypeInterface {
        if ($this->dpopProofValidator === null) {
            return $grantType;
        }

        if ($grantType instanceof DPoPGrantTypeInterface) {
            return $grantType->withDPoP($this->dpopRequired, $keyThumbprint, $claimProof);
        }

        // The client would get a token that is not bound to its key
        return $keyThumbprint === null && $this->dpopRequired === false
            ? $grantType
            : throw self::grantWithoutDPoPSupport();
    }

    private static function grantWithoutDPoPSupport(): LogicException
    {
        return new LogicException('The grant type must implement ' . DPoPGrantTypeInterface::class . ' to support DPoP');
    }

    /**
     * @return non-empty-string|null
     */
    private static function getDPoPKeyThumbprint(AuthorizationRequestInterface $authRequest): ?string
    {
        return $authRequest instanceof DPoPAuthorizationRequestInterface ? $authRequest->getDPoPKeyThumbprint() : null;
    }

    /**
     * @throws LogicException If the grant ignored the `dpop_jkt` parameter
     */
    private function assertDPoPParameterIsKept(
        ServerRequestInterface $request,
        AuthorizationRequestInterface $authRequest
    ): void {
        $keyThumbprint = $request->getQueryParams()['dpop_jkt'] ?? '';

        if (
            $this->dpopProofValidator !== null
            && $keyThumbprint !== ''
            && $keyThumbprint !== self::getDPoPKeyThumbprint($authRequest)
        ) {
            throw new LogicException('The grant type must pass the dpop_jkt parameter on to the authorization request');
        }
    }

    /**
     * Other grants cannot know that a client must use DPoP. At the token endpoint the response type checks it.
     *
     * @throws LogicException
     */
    private function assertDPoPClientIsSupported(
        GrantTypeInterface $grantType,
        AuthorizationRequestInterface $authRequest
    ): void {
        if ($grantType instanceof DPoPGrantTypeInterface) {
            return;
        }

        try {
            $client = $authRequest->getClient();
        } catch (Error) {
            // A custom grant does not have to set the client
            return;
        }

        if ($client instanceof DPoPClientEntityInterface && $client->hasDPoPBoundAccessTokens()) {
            throw self::grantWithoutDPoPSupport();
        }
    }

    /**
     * Notice when a custom response type presents a bound token as a Bearer token.
     *
     * @throws LogicException
     */
    private function assertDPoPTokenType(ResponseInterface $response): void
    {
        $body = $response->getBody();

        // Some streams send everything right away
        if (!$body->isReadable() || !$body->isSeekable()) {
            return;
        }

        $parameters = json_decode((string) $body, true);
        $tokenType = is_array($parameters) ? $parameters['token_type'] ?? null : null;

        if (!is_string($tokenType) || strcasecmp($tokenType, 'DPoP') !== 0) {
            throw new LogicException('The `token_type` of a response with a DPoP-bound access token must be "DPoP"');
        }
    }

    private function setDPoPKeyThumbprint(ResponseTypeInterface $responseType, DPoPProof $dpopProof): void
    {
        if (!$responseType instanceof DPoPResponseTypeInterface) {
            throw new LogicException(
                'The response type must implement ' . DPoPResponseTypeInterface::class . ' to support DPoP'
            );
        }

        $responseType->setDPoPKeyThumbprint($dpopProof->keyThumbprint);
    }

    /**
     * Supply a new nonce with a successful response, which saves the client an extra request (RFC 9449, section 8.2).
     */
    private function addDPoPNonce(ResponseInterface $response, DPoPProof $dpopProof): ResponseInterface
    {
        $nonce = $this->dpopProofValidator?->getNonce();

        return $nonce === null || $nonce === $dpopProof->nonce ? $response : $response->withHeader('DPoP-Nonce', $nonce);
    }
}
