<?php

/**
 * @author      Alex Bilbie <hello@alexbilbie.com>
 * @copyright   Copyright (c) Alex Bilbie
 * @license     http://mit-license.org/
 *
 * @link        https://github.com/thephpleague/oauth2-server
 */

declare(strict_types=1);

namespace League\OAuth2\Server\Repositories;

use DateTimeImmutable;

/**
 * Remembers which client assertions have been used, so that a captured one cannot be replayed.
 *
 * @see https://www.rfc-editor.org/rfc/rfc7521#section-8.2
 */
interface ClientAssertionRepositoryInterface
{
    /**
     * Atomically mark a client assertion as used. Of any number of concurrent calls with the same identifier, only one
     * may return true.
     *
     * This has to be a single atomic operation that is visible to all servers with the same issuer identifier at once,
     * not a read followed by a write. Typically that is an insert into a table with a unique key, or a Redis command:
     *
     *     SET client_assertion:{$assertionId} 1 NX EXAT {$expiresAt->getTimestamp()}
     *
     * If the storage is not available, throw an exception. Returning true would allow replays.
     *
     * @param non-empty-string  $assertionId 43 characters of the base64url alphabet, derived from the client and the
     *                                       `jti` of the assertion. Case is significant, so mind the collation of a
     *                                       database column
     * @param DateTimeImmutable $expiresAt   From this time on the identifier may be forgotten. Not before, or the
     *                                       assertion can be used again. This is a minute after the assertion is no longer
     *                                       accepted, so the clock of the storage must not be ahead by more than that
     *
     * @return bool False if the assertion has been used before
     */
    public function claimClientAssertion(string $assertionId, DateTimeImmutable $expiresAt): bool;
}
