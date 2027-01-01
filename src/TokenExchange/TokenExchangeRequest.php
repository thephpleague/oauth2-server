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

use League\OAuth2\Server\Entities\ClientEntityInterface;
use Psr\Http\Message\ServerRequestInterface;

/**
 * A token exchange request whose client is authenticated and whose tokens are
 * validated. Everything else is what the client asks for.
 */
final class TokenExchangeRequest
{
    /**
     * @param list<non-empty-string> $resources
     * @param list<non-empty-string> $audiences
     * @param list<string>           $scopes
     */
    public function __construct(
        private ServerRequestInterface $serverRequest,
        private ClientEntityInterface $client,
        private string $subjectTokenType,
        private ValidatedToken $subjectToken,
        private ?string $actorTokenType = null,
        private ?ValidatedToken $actorToken = null,
        private array $resources = [],
        private array $audiences = [],
        private array $scopes = []
    ) {
    }

    public function getServerRequest(): ServerRequestInterface
    {
        return $this->serverRequest;
    }

    /**
     * The client that makes the request and gets the new token. The subject token was often issued to another one.
     */
    public function getClient(): ClientEntityInterface
    {
        return $this->client;
    }

    public function getSubjectTokenType(): string
    {
        return $this->subjectTokenType;
    }

    public function getSubjectToken(): ValidatedToken
    {
        return $this->subjectToken;
    }

    public function getActorTokenType(): ?string
    {
        return $this->actorTokenType;
    }

    public function getActorToken(): ?ValidatedToken
    {
        return $this->actorToken;
    }

    /**
     * The party that wants to act for the subject: the one in the actor token, or the client if there is none.
     */
    public function getActor(): Actor
    {
        return $this->actorToken === null ? Actor::fromClient($this->client) : Actor::fromToken($this->actorToken);
    }

    /**
     * The URIs of the services the new token is meant for (`resource`).
     *
     * @return list<non-empty-string>
     */
    public function getResources(): array
    {
        return $this->resources;
    }

    /**
     * The logical names of the services the new token is meant for (`audience`).
     *
     * @return list<non-empty-string>
     */
    public function getAudiences(): array
    {
        return $this->audiences;
    }

    /**
     * The scopes of the new token, unless the policy limits them. These are the scopes of the subject token if the
     * client did not ask for any.
     *
     * They may exceed the subject token. The request fails then, unless the approval allows it.
     *
     * @return list<string>
     */
    public function getScopes(): array
    {
        return $this->scopes;
    }
}
