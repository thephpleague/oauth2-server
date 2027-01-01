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
use SensitiveParameter;

use function is_array;
use function is_string;
use function json_decode;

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
     * Refuse a code or refresh token that is bound to another key. This is the last resort for grants that override the
     * methods with the actual checks.
     *
     * @param string $payload The decrypted code or refresh token
     *
     * @throws OAuthServerException
     */
    private function assertPayloadIsNotBoundToAnotherKey(
        #[SensitiveParameter]
        string $payload
    ): void {
        $payload = json_decode($payload, true);

        if (is_array($payload) && $this->isBoundToAnotherKey($payload['dpop_jkt'] ?? null)) {
            throw OAuthServerException::invalidGrant('The code or token is bound to another DPoP key');
        }
    }

    /**
     * Notice when a grant that builds its own authorization code leaves out the key of the authorization request.
     *
     * @param string $payload What is about to be encrypted
     *
     * @throws LogicException
     */
    private function assertCodeIsBound(
        #[SensitiveParameter]
        string $payload
    ): void {
        if ($this->dpopKeyThumbprint === null || $this->claimDPoPProof !== null) {
            return;
        }

        $payload = json_decode($payload, true);

        if (
            is_array($payload)
            && isset($payload['auth_code_id'])
            && ($payload['dpop_jkt'] ?? null) !== $this->dpopKeyThumbprint
        ) {
            throw new LogicException(
                'The authorization code must be bound to the DPoP key. Add getAuthCodeBinding() to its payload'
            );
        }
    }

    /**
     * Get the member that binds the authorization code to the key in the `dpop_jkt` parameter. A grant that builds its
     * own payload must add it.
     *
     * @return array{dpop_jkt?: non-empty-string}
     */
    protected function getAuthCodeBinding(AuthorizationRequestInterface $authorizationRequest): array
    {
        $keyThumbprint = $authorizationRequest instanceof DPoPAuthorizationRequestInterface
            ? $authorizationRequest->getDPoPKeyThumbprint()
            : null;

        return $keyThumbprint === null ? [] : ['dpop_jkt' => $keyThumbprint];
    }

    /**
     * Refuse the `dpop_jkt` parameter, for grants that issue tokens at the authorization endpoint. Ignoring it would give
     * the client a Bearer token where it expects a bound one.
     *
     * @param string $redirectUri Where to send the error
     *
     * @throws OAuthServerException
     */
    protected function refuseDPoPKeyThumbprint(ServerRequestInterface $request, string $redirectUri): void
    {
        if ($this->dpopEnabled && ($request->getQueryParams()['dpop_jkt'] ?? '') !== '') {
            throw self::invalidDPoPKeyThumbprint($redirectUri, 'This grant cannot issue DPoP-bound access tokens');
        }
    }

    private static function invalidDPoPKeyThumbprint(string $redirectUri, ?string $hint = null): OAuthServerException
    {
        $exception = OAuthServerException::invalidRequest('dpop_jkt', $hint);

        return new OAuthServerException(
            $exception->getMessage(),
            $exception->getCode(),
            $exception->getErrorType(),
            $exception->getHttpStatusCode(),
            $exception->getHint(),
            $redirectUri
        );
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
            throw self::invalidDPoPKeyThumbprint($redirectUri);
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
