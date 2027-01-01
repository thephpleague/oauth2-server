<?php

/**
 * @author      Alex Bilbie <hello@alexbilbie.com>
 * @copyright   Copyright (c) Alex Bilbie
 * @license     http://mit-license.org/
 *
 * @link        https://github.com/thephpleague/oauth2-server
 */

declare(strict_types=1);

namespace League\OAuth2\Server\TokenExchange;

use DateInterval;
use DateTimeImmutable;
use InvalidArgumentException;

use function array_unique;
use function array_values;
use function in_array;

/**
 * Approves a token exchange. Immutable, the methods return a changed copy.
 *
 * Without further calls the new token gets no more than the subject token has:
 * no other scopes, no other resources and no longer lifetime. A request that
 * needs more fails, unless the method for it has been called.
 */
final class TokenExchangeApproval
{
    /**
     * @var list<string>|null
     */
    private ?array $scopeLimit = null;

    /**
     * @var list<string>
     */
    private array $scopesBeyondSubjectToken = [];

    /**
     * @var list<non-empty-string>|null
     */
    private ?array $resources = null;

    private bool $resourceRestrictionRemoved = false;

    private ?DateInterval $maxLifetime = null;

    private bool $lifetimeBeyondSubjectTokenAllowed = false;

    private bool $clientAsSubjectAllowed = false;

    private bool $senderConstrainedTokensAccepted = false;

    private function __construct(private bool $isDelegation)
    {
    }

    /**
     * The actor acts for the subject and stays visible: the new token names it in the `act` claim. The actor is the
     * party in the actor token, or the client if there is none.
     */
    public static function delegation(): self
    {
        return new self(true);
    }

    /**
     * The new token does not tell that somebody else acts for the subject, even if there is an actor token. Actors
     * that are already named in the subject token are kept.
     */
    public static function impersonation(): self
    {
        return new self(false);
    }

    /**
     * Issue at most these scopes. Scopes that the client did not ask for are not added.
     *
     * @param string[] $scopes
     */
    public function withScopeLimit(array $scopes): self
    {
        $approval = clone $this;
        $approval->scopeLimit = array_values($scopes);

        return $approval;
    }

    /**
     * Let the client have these scopes if it asks for them, although the subject token does not grant them.
     *
     * @param string[] $scopes
     */
    public function withScopesBeyondSubjectToken(array $scopes): self
    {
        $approval = clone $this;
        $approval->scopesBeyondSubjectToken = array_values($scopes);

        return $approval;
    }

    /**
     * Restrict the new token to exactly these resources, whatever the request and the subject token say.
     *
     * This is needed if the client asks for an audience, whose meaning only the application knows, or for a resource
     * the subject token is not valid for.
     *
     * @param string[] $resources
     */
    public function withResources(array $resources): self
    {
        $valid = [];

        foreach ($resources as $resource) {
            if ($resource === '') {
                throw new InvalidArgumentException('A resource cannot be empty');
            }

            $valid[] = $resource;
        }

        if ($valid === []) {
            throw new InvalidArgumentException(
                'At least one resource is required. Use withoutResourceRestriction() for a token without any'
            );
        }

        $approval = clone $this;
        $approval->resources = array_values(array_unique($valid));
        $approval->resourceRestrictionRemoved = false;

        return $approval;
    }

    /**
     * Issue a token that is not restricted to any resource, although the client asked for specific ones or the
     * subject token is restricted.
     */
    public function withoutResourceRestriction(): self
    {
        $approval = clone $this;
        $approval->resources = null;
        $approval->resourceRestrictionRemoved = true;

        return $approval;
    }

    /**
     * Shorten the lifetime of the new token.
     */
    public function withMaxLifetime(DateInterval $maxLifetime): self
    {
        $now = new DateTimeImmutable();

        if ($now->add($maxLifetime) <= $now) {
            throw new InvalidArgumentException('The maximum lifetime must be positive');
        }

        $approval = clone $this;
        $approval->maxLifetime = $maxLifetime;

        return $approval;
    }

    /**
     * Let the new token be valid for longer than the subject token.
     *
     * The new token can be exchanged again before it expires. If the policy approves that in the same way, a client can
     * keep its access forever, without the user. So only use this for tokens that the policy does not accept as subject
     * tokens, or limit the time since the user's approval there.
     */
    public function withLifetimeBeyondSubjectToken(): self
    {
        $approval = clone $this;
        $approval->lifetimeBeyondSubjectTokenAllowed = true;

        return $approval;
    }

    /**
     * Accept a subject token that another client got for itself, as with the client credentials grant.
     *
     * The identifier of that client then is the user identifier of the new token. Only use this if no user can have
     * the same identifier as a client, or the token gives access to the account of that user.
     */
    public function withClientAsSubject(): self
    {
        $approval = clone $this;
        $approval->clientAsSubjectAllowed = true;

        return $approval;
    }

    /**
     * Accept subject and actor tokens that are bound to a key, such as DPoP or mutual TLS tokens.
     *
     * Nobody has proven to possess the key, and the new token is not bound to any. So somebody who stole the token,
     * and could not use it, may get a usable one.
     */
    public function withSenderConstrainedTokensAccepted(): self
    {
        $approval = clone $this;
        $approval->senderConstrainedTokensAccepted = true;

        return $approval;
    }

    public function isDelegation(): bool
    {
        return $this->isDelegation;
    }

    public function isWithinScopeLimit(string $scope): bool
    {
        return $this->scopeLimit === null || in_array($scope, $this->scopeLimit, true);
    }

    /**
     * @return list<string>
     */
    public function getScopesBeyondSubjectToken(): array
    {
        return $this->scopesBeyondSubjectToken;
    }

    /**
     * @return list<non-empty-string>|null Null if the policy did not choose any
     */
    public function getResources(): ?array
    {
        return $this->resources;
    }

    public function isResourceRestrictionRemoved(): bool
    {
        return $this->resourceRestrictionRemoved;
    }

    public function getMaxLifetime(): ?DateInterval
    {
        return $this->maxLifetime;
    }

    public function isLifetimeBeyondSubjectTokenAllowed(): bool
    {
        return $this->lifetimeBeyondSubjectTokenAllowed;
    }

    public function isClientAsSubjectAllowed(): bool
    {
        return $this->clientAsSubjectAllowed;
    }

    public function areSenderConstrainedTokensAccepted(): bool
    {
        return $this->senderConstrainedTokensAccepted;
    }
}
