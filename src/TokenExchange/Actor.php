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

use InvalidArgumentException;
use League\OAuth2\Server\Entities\ClientEntityInterface;

use function array_diff_key;
use function array_flip;
use function array_key_exists;
use function array_reverse;
use function is_array;
use function is_string;

/**
 * A party that acts for the subject of a token (RFC 8693, section 4.1).
 *
 * Only the current actor matters for access control. The prior actors are
 * informational.
 */
final class Actor
{
    /**
     * They say nothing about the identity of the actor and are not used in the claim (section 4.1)
     */
    private const NON_IDENTITY_CLAIMS = ['aud', 'exp', 'iat', 'jti', 'nbf'];

    /**
     * @var non-empty-array<non-empty-string, mixed>
     */
    private array $claims;

    /**
     * @param array<array-key, mixed> $claims        The claims that identify the actor, usually `sub`
     * @param Actor|null              $previousActor The party that was acting before
     *
     * @throws InvalidArgumentException If the claims do not identify anyone or are malformed
     */
    public function __construct(array $claims, private ?Actor $previousActor = null)
    {
        $identity = [];

        foreach (array_diff_key($claims, array_flip(self::NON_IDENTITY_CLAIMS)) as $name => $value) {
            if (!is_string($name) || $name === '' || $name === 'act') {
                throw new InvalidArgumentException('The claims of an actor must have a name other than "act"');
            }

            $identity[$name] = $value;
        }

        foreach (['sub', 'iss', 'client_id'] as $name) {
            if (array_key_exists($name, $identity) && (!is_string($identity[$name]) || $identity[$name] === '')) {
                throw new InvalidArgumentException('The identifiers of an actor must be non-empty strings');
            }
        }

        if ($identity === []) {
            throw new InvalidArgumentException('An actor must have a claim that identifies it');
        }

        $this->claims = $identity;
    }

    /**
     * A client is identified by both `sub` and `client_id`, because a user may have the same identifier.
     */
    public static function fromClient(ClientEntityInterface $client): self
    {
        return new self(['sub' => $client->getIdentifier(), 'client_id' => $client->getIdentifier()]);
    }

    public static function fromToken(ValidatedToken $token): self
    {
        $claims = ['sub' => $token->getSubject()];

        if ($token->getIssuer() !== null) {
            $claims['iss'] = $token->getIssuer();
        }

        if ($token->representsClient()) {
            $claims['client_id'] = $token->getSubject();
        }

        return new self($claims);
    }

    /**
     * Read the value of an `act` claim, including the prior actors.
     *
     * @throws InvalidArgumentException If the claim is malformed
     */
    public static function fromClaim(mixed $claim): self
    {
        $chain = [];

        do {
            if (!is_array($claim)) {
                throw new InvalidArgumentException('An "act" claim must be a JSON object');
            }

            $hasPrevious = array_key_exists('act', $claim);
            $previous = $claim['act'] ?? null;
            unset($claim['act']);

            $chain[] = $claim;
            $claim = $previous;
        } while ($hasPrevious);

        $actor = null;

        foreach (array_reverse($chain) as $claims) {
            $actor = new self($claims, $actor);
        }

        return $actor;
    }

    /**
     * The same actor, as the next one in the chain of delegation.
     */
    public function withPreviousActor(?Actor $previousActor): self
    {
        return new self($this->claims, $previousActor);
    }

    /**
     * @return non-empty-array<non-empty-string, mixed>
     */
    public function getClaims(): array
    {
        return $this->claims;
    }

    public function getPreviousActor(): ?Actor
    {
        return $this->previousActor;
    }

    /**
     * The number of actors in the chain, this one included.
     */
    public function getDepth(): int
    {
        $depth = 1;

        for ($actor = $this->previousActor; $actor !== null; $actor = $actor->previousActor) {
            $depth++;
        }

        return $depth;
    }

    /**
     * The value of the `act` claim.
     *
     * @return non-empty-array<non-empty-string, mixed>
     */
    public function toClaim(): array
    {
        $claim = $this->claims;

        if ($this->previousActor !== null) {
            $claim['act'] = $this->previousActor->toClaim();
        }

        return $claim;
    }
}
