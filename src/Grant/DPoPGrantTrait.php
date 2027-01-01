<?php

/**
 * @author      Alex Bilbie <hello@alexbilbie.com>
 * @copyright   Copyright (c) Alex Bilbie
 * @license     http://mit-license.org/
 *
 * @link        https://github.com/thephpleague/oauth2-server
 */

declare(strict_types=1);

namespace League\OAuth2\Server\Grant;

use Closure;
use League\OAuth2\Server\DPoP\JsonWebKey;
use League\OAuth2\Server\Entities\AccessTokenEntityInterface;
use League\OAuth2\Server\Entities\ClientEntityInterface;
use League\OAuth2\Server\Entities\DPoPBoundTokenInterface;
use League\OAuth2\Server\Entities\DPoPClientEntityInterface;
use League\OAuth2\Server\Entities\ScopeEntityInterface;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\RequestTypes\AuthorizationRequestInterface;
use League\OAuth2\Server\RequestTypes\DPoPAuthorizationRequestInterface;
use LogicException;
use Psr\Http\Message\ServerRequestInterface;

use function is_string;

/**
 * The DPoP part of {@see AbstractGrant}.
 */
trait DPoPGrantTrait
{
    private bool $dpopEnabled = false;

    private bool $dpopRequired = false;

    /**
     * @var non-empty-string|null
     */
    private ?string $dpopKeyThumbprint = null;

    /**
     * @var (Closure(): void)|null
     */
    private ?Closure $claimDPoPProof = null;

    /**
     * {@inheritdoc}
     */
    public function withDPoP(bool $required, ?string $keyThumbprint = null, ?Closure $claimProof = null): static
    {
        $grant = clone $this;
        $grant->dpopEnabled = true;
        $grant->dpopRequired = $required;
        $grant->dpopKeyThumbprint = $keyThumbprint;
        $grant->claimDPoPProof = $claimProof;

        return $grant;
    }

    /**
     * Whether the client may only get tokens that are bound to a DPoP key.
     */
    protected function isDPoPRequired(ClientEntityInterface $client): bool
    {
        return $this->dpopRequired
            || ($client instanceof DPoPClientEntityInterface && $client->hasDPoPBoundAccessTokens());
    }

    /**
     * Find out whether an access token can be issued as far as DPoP is concerned, and use up the proof. Call this when
     * everything else has been checked, and before anything is used up or revoked.
     *
     * issueAccessToken() does the same, but it may be overridden, and the grant may have used something up by then.
     *
     * @param ScopeEntityInterface[] $scopes
     *
     * @throws OAuthServerException If the client has to use DPoP and didn't, or if the proof has been used before
     * @throws LogicException       If the access token entity does not support DPoP
     */
    protected function assertTokenCanBeIssued(ClientEntityInterface $client, array $scopes, ?string $userIdentifier): void
    {
        $this->assertDPoPUsedIfRequired($client);

        if ($this->dpopKeyThumbprint !== null) {
            $this->requireDPoPSupport($this->accessTokenRepository->getNewToken($client, $scopes, $userIdentifier));
            $this->claimDPoPProof();
        }
    }

    /**
     * @throws OAuthServerException If the proof has been used before
     */
    private function claimDPoPProof(): void
    {
        // The key may also come from an authorization request, where the client has not proven anything
        ($this->claimDPoPProof ?? throw new LogicException('An access token cannot be bound to a key without a proof'))();
    }

    /**
     * @throws OAuthServerException
     */
    private function assertDPoPUsedIfRequired(ClientEntityInterface $client): void
    {
        if ($this->dpopKeyThumbprint === null && $this->isDPoPRequired($client)) {
            throw OAuthServerException::invalidDPoPProof('A DPoP proof is required');
        }
    }

    /**
     * Bind a new access token to the key of the request, if there is one.
     *
     * @throws OAuthServerException
     */
    private function bindAccessToken(AccessTokenEntityInterface $accessToken, ClientEntityInterface $client): void
    {
        $this->assertDPoPUsedIfRequired($client);

        if ($this->dpopKeyThumbprint !== null) {
            $this->requireDPoPSupport($accessToken)->setDPoPKeyThumbprint($this->dpopKeyThumbprint);
            $this->claimDPoPProof();
        }
    }

    private function requireDPoPSupport(AccessTokenEntityInterface $accessToken): DPoPBoundTokenInterface
    {
        return $accessToken instanceof DPoPBoundTokenInterface ? $accessToken : throw new LogicException(
            'The access token entity must implement ' . DPoPBoundTokenInterface::class . ' to support DPoP'
        );
    }

    /**
     * Whether an authorization code or refresh token may be used in this request.
     *
     * This does not depend on DPoP being enabled: a code or token that was bound before it was disabled stays bound.
     *
     * @param mixed $keyThumbprint The `dpop_jkt` member of the payload, null if it is not bound to a key
     */
    protected function isBoundToAnotherKey(mixed $keyThumbprint): bool
    {
        return $keyThumbprint !== null && $keyThumbprint !== $this->dpopKeyThumbprint;
    }

    /**
     * Bind the authorization code to the key in the `dpop_jkt` parameter (RFC 9449, section 10). Without DPoP the
     * parameter is ignored, like any unknown parameter.
     *
     * @param string $redirectUri Where to send the error
     *
     * @throws OAuthServerException
     * @throws LogicException       If the authorization request implementation cannot carry the thumbprint
     */
    protected function applyDPoPKeyThumbprint(
        AuthorizationRequestInterface $authorizationRequest,
        ServerRequestInterface $request,
        string $redirectUri
    ): void {
        $keyThumbprint = $request->getQueryParams()['dpop_jkt'] ?? '';

        if ($this->dpopEnabled === false || $keyThumbprint === '') {
            return;
        }

        if (!is_string($keyThumbprint) || !JsonWebKey::isThumbprint($keyThumbprint)) {
            $exception = OAuthServerException::invalidRequest('dpop_jkt');

            throw new OAuthServerException(
                $exception->getMessage(),
                $exception->getCode(),
                $exception->getErrorType(),
                $exception->getHttpStatusCode(),
                $exception->getHint(),
                $redirectUri
            );
        }

        if (!$authorizationRequest instanceof DPoPAuthorizationRequestInterface) {
            throw new LogicException(
                'The authorization request must implement ' . DPoPAuthorizationRequestInterface::class
                . ' to support the dpop_jkt parameter'
            );
        }

        $authorizationRequest->setDPoPKeyThumbprint($keyThumbprint);
    }
}
