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
use League\OAuth2\Server\DPoP\DPoPProof;
use League\OAuth2\Server\DPoP\DPoPProofValidator;
use League\OAuth2\Server\EventEmitting\EmitterAwareInterface;
use League\OAuth2\Server\EventEmitting\EmitterAwarePolyfill;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\Grant\DPoPGrantTypeInterface;
use League\OAuth2\Server\Grant\GrantTypeInterface;
use League\OAuth2\Server\Repositories\AccessTokenRepositoryInterface;
use League\OAuth2\Server\Repositories\ClientRepositoryInterface;
use League\OAuth2\Server\Repositories\ScopeRepositoryInterface;
use League\OAuth2\Server\RequestTypes\AuthorizationRequestInterface;
use League\OAuth2\Server\ResponseTypes\AbstractResponseType;
use League\OAuth2\Server\ResponseTypes\BearerTokenResponse;
use League\OAuth2\Server\ResponseTypes\DPoPResponseTypeInterface;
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
                return $this->withDPoP($grantType)->validateAuthorizationRequest($request);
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
        return $this->withDPoP($this->enabledGrantTypes[$authRequest->getGrantTypeId()])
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
            $dpopProof = $this->checkDPoPProof($request);

            if ($dpopProof !== null) {
                $claimProof = $this->createDPoPProofClaim($dpopProof);
                $grantType = $this->withDPoP($grantType, $dpopProof->keyThumbprint, $claimProof);
                $this->setDPoPKeyThumbprint($responseType, $dpopProof);
            }

            $tokenResponse = $grantType->respondToAccessTokenRequest(
                $request,
                $responseType,
                $this->grantTypeAccessTokenTTL[$grantType->getIdentifier()]
            );

            if ($dpopProof === null) {
                return $tokenResponse->generateHttpResponse($response);
            }

            // In case the grant has not done it. A proof must never be accepted without this
            $claimProof();

            return $this->addDPoPNonce($tokenResponse->generateHttpResponse($response), $dpopProof);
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
     * @param bool $required Whether to reject token requests without a DPoP proof, and the implicit grant. To require
     *                       it from some clients only, implement DPoPClientEntityInterface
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
        return $keyThumbprint === null ? $grantType : throw new LogicException(
            'The grant type must implement ' . DPoPGrantTypeInterface::class . ' to support DPoP'
        );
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
