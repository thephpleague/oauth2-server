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

use League\OAuth2\Server\Entities\ClientEntityInterface;
use League\OAuth2\Server\Entities\ScopeEntityInterface;
use Psr\Http\Message\ServerRequestInterface;

use function array_values;

/**
 * The application's policy hook for RFC 8707 resources. Emitted before
 * anything is issued, as
 *
 * - {@see RequestEvent::ACCESS_TOKEN_RESOURCES_RESOLVING} for every access
 *   token that a grant of this library issues: with each token request,
 *   refresh included, and with the authorization request of the implicit
 *   grant.
 * - {@see RequestEvent::AUTHORIZATION_RESOURCES_RESOLVING} with the
 *   authorization request of the authorization code grant. This allows to
 *   refuse early or to set a default, but does not replace the check above.
 *
 * Without a listener a client can choose any resource, as every well-formed URI
 * is accepted. In the `resource` claim this can only narrow a token. But if the
 * entity puts the resources in the `aud` claim, the client chooses which resource
 * servers accept its token. A listener then has to check what it may use.
 *
 * If no resources are requested the list is empty, and the token will be
 * unrestricted unless a listener sets a default or denies the request.
 *
 * A custom grant, or a subclass with its own respondToAccessTokenRequest(),
 * that calls issueAccessToken() itself does not emit this event and ignores the
 * `resource` parameter. It has to call getRequestedResources(),
 * resolveResources(), setGrantedResources() if there is a refresh token, and
 * issueResourceRestrictedAccessToken() instead. If the grant was approved
 * earlier, as with a code, narrowResources() comes after the first one.
 */
class RequestAccessTokenResourcesEvent extends RequestEvent
{
    private bool $requestDenied = false;

    private ?string $denyReason = null;

    private bool $restrictionRemoved = false;

    /**
     * @param string|null            $userIdentifier Null if there is no user, or not yet (authorization requests)
     * @param ScopeEntityInterface[] $scopes
     * @param list<string>           $resources
     */
    public function __construct(
        string $name,
        ServerRequestInterface $request,
        private ClientEntityInterface $client,
        private ?string $userIdentifier,
        private array $scopes,
        private array $resources
    ) {
        parent::__construct($name, $request);
    }

    public function getClient(): ClientEntityInterface
    {
        return $this->client;
    }

    public function getUserIdentifier(): ?string
    {
        return $this->userIdentifier;
    }

    /**
     * @return ScopeEntityInterface[]
     */
    public function getScopes(): array
    {
        return $this->scopes;
    }

    /**
     * @return list<string>
     */
    public function getResources(): array
    {
        return $this->resources;
    }

    /**
     * Replace the resources. Leaving none of the requested resources denies
     * the request, see {@see removeRestriction()} for an unrestricted token.
     *
     * @param string[] $resources
     */
    public function setResources(array $resources): void
    {
        $this->resources = array_values($resources);
        $this->restrictionRemoved = false;
    }

    /**
     * Issue an unrestricted token, although the client asked for specific
     * resources or the grant is bound to some.
     *
     * With {@see RequestEvent::ACCESS_TOKEN_RESOURCES_RESOLVING} this applies to
     * one access token. The refresh token keeps the resources, so the client can
     * repeat them, and the restriction has to be removed again on each refresh.
     *
     * With {@see RequestEvent::AUTHORIZATION_RESOURCES_RESOLVING} the whole grant
     * becomes unrestricted and the requested resources are forgotten. A client
     * that repeats its `resource` with the token request then gets an
     * `invalid_target` error. Use the other event if clients do that.
     */
    public function removeRestriction(): void
    {
        $this->resources = [];
        $this->restrictionRemoved = true;
    }

    public function isRestrictionRemoved(): bool
    {
        return $this->restrictionRemoved;
    }

    /**
     * Refuse the request with an `invalid_target` error (RFC 8707 section 2).
     * Other listeners cannot undo this.
     *
     * @param string|null $reason Sent to the client as hint
     */
    public function denyRequest(?string $reason = null): void
    {
        $this->requestDenied = true;
        $this->denyReason = $reason;
    }

    public function isRequestDenied(): bool
    {
        return $this->requestDenied;
    }

    public function getDenyReason(): ?string
    {
        return $this->denyReason;
    }
}
