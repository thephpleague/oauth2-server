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

use DateTimeImmutable;
use InvalidArgumentException;

/**
 * What a token validator found out about a subject or actor token.
 */
final class ValidatedToken
{
    /**
     * @param string                         $subject          The user, or the client if no user is involved, as known
     *                                                         to this server
     * @param string|null                    $clientIdentifier The client of this server the token was issued to. Null
     *                                                         for tokens of other issuers
     * @param list<string>                   $scopes           The scopes of this server the token grants
     * @param DateTimeImmutable|null         $expiryDateTime   Null if the token does not expire
     * @param string|null                    $issuer           The issuer of the subject, if it is known
     * @param list<non-empty-string>         $resources        The resources the token is restricted to. Empty if it is
     *                                                         not restricted
     * @param Actor|null                     $actor            The current actor (`act`), with the prior ones
     * @param array<array-key, mixed>|null   $mayAct           The party that may act for the subject (`may_act`)
     * @param array<array-key, mixed>|null   $confirmation     The key the token is bound to (`cnf`). Anything but null,
     *                                                         even an empty array, means the token is bound
     * @param string|null                    $identifier       The identifier of the token (`jti`)
     * @param array<non-empty-string, mixed> $claims           All claims, for the policy
     */
    public function __construct(
        private string $subject,
        private ?string $clientIdentifier = null,
        private array $scopes = [],
        private ?DateTimeImmutable $expiryDateTime = null,
        private ?string $issuer = null,
        private array $resources = [],
        private ?Actor $actor = null,
        private ?array $mayAct = null,
        private ?array $confirmation = null,
        private ?string $identifier = null,
        private array $claims = []
    ) {
        if ($subject === '') {
            throw new InvalidArgumentException('The subject of a token cannot be empty');
        }
    }

    /**
     * @return non-empty-string
     */
    public function getSubject(): string
    {
        /** @var non-empty-string $subject */
        $subject = $this->subject;

        return $subject;
    }

    /**
     * Whether the token was issued to a client for itself, as with the client credentials grant.
     *
     * This is also the case for a user who has the same identifier as the client. The token does not tell the two
     * apart.
     */
    public function representsClient(): bool
    {
        return $this->subject === $this->clientIdentifier;
    }

    public function getClientIdentifier(): ?string
    {
        return $this->clientIdentifier;
    }

    /**
     * @return list<string>
     */
    public function getScopes(): array
    {
        return $this->scopes;
    }

    public function getExpiryDateTime(): ?DateTimeImmutable
    {
        return $this->expiryDateTime;
    }

    public function getIssuer(): ?string
    {
        return $this->issuer;
    }

    /**
     * @return list<non-empty-string>
     */
    public function getResources(): array
    {
        return $this->resources;
    }

    public function getActor(): ?Actor
    {
        return $this->actor;
    }

    /**
     * @return array<array-key, mixed>|null
     */
    public function getMayAct(): ?array
    {
        return $this->mayAct;
    }

    /**
     * @return array<array-key, mixed>|null
     */
    public function getConfirmation(): ?array
    {
        return $this->confirmation;
    }

    public function getIdentifier(): ?string
    {
        return $this->identifier;
    }

    /**
     * @return array<non-empty-string, mixed>
     */
    public function getClaims(): array
    {
        return $this->claims;
    }
}
