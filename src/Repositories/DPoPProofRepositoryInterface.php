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
 * Remembers which DPoP proofs have been used, so that a captured proof cannot be replayed.
 *
 * @see https://www.rfc-editor.org/rfc/rfc9449#section-11.1
 */
interface DPoPProofRepositoryInterface
{
    /**
     * Atomically mark a DPoP proof as used. Of any number of concurrent calls with the same identifier, only one may
     * return true.
     *
     * This has to be a single atomic operation that is visible to all servers behind the same URI at once, not a read
     * followed by a write. Typically that is an insert into a table with a unique key, or a Redis command:
     *
     *     SET dpop:{$proofId} 1 NX EXAT {$expiresAt->getTimestamp()}
     *
     * If the storage is not available, throw an exception. Returning true would allow replays.
     *
     * @param non-empty-string  $proofId   43 characters of the base64url alphabet, derived from the key and the `jti` of
     *                                     the proof. Case is significant, so mind the collation of a database column
     * @param DateTimeImmutable $expiresAt From this time on the identifier may be forgotten. Not before, or the proof can
     *                                     be used again. This is a minute after the proof gets too old, so the clock of
     *                                     the storage must not be ahead by more than that
     *
     * @return bool False if the proof has been used before
     */
    public function claimProof(string $proofId, DateTimeImmutable $expiresAt): bool;
}
