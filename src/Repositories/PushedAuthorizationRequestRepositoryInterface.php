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
 * Storage for pushed authorization requests (RFC 9126).
 *
 * The payload is opaque. The library puts everything it has to check in it, such as the client and the expiry time, so
 * an implementation only has to return it exactly as it was given. It is ASCII and always smaller than 64 KiB.
 */
interface PushedAuthorizationRequestRepositoryInterface extends RepositoryInterface
{
    /**
     * Store a pushed authorization request.
     *
     * @param non-empty-string  $reference The random part of the request URI: 64 lowercase hexadecimal digits
     * @param DateTimeImmutable $keepUntil Keep the request at least until this time, unless it is claimed. It is an hour
     *                                     later than the expiry of the request URI, because a user who opened the
     *                                     authorization page in time may still be logging in or deciding. The library
     *                                     refuses the request after that, so it can be deleted.
     */
    public function persistPushedAuthorizationRequest(string $reference, string $payload, DateTimeImmutable $keepUntil): void;

    /**
     * Get the payload of a pushed authorization request, or null if it doesn't exist or was claimed.
     *
     * This must not use up the request: it is called each time the authorization page is loaded, and before the request
     * is claimed.
     */
    public function getPushedAuthorizationRequest(string $reference): ?string;

    /**
     * Atomically use up the pushed authorization request. Of any number of concurrent calls, only one may return true.
     *
     * This has to be a single atomic operation that is visible to other requests at once, not a read followed by a
     * write. With SQL that is typically one statement, returning whether it changed exactly one row:
     *
     *     DELETE FROM pushed_authorization_requests WHERE reference = ?
     *
     * It is called when the authorization request is completed, right before the user is sent back to the client. Do not
     * check the expiry here, the library has done that. If completing the request fails after this, it stays used.
     *
     * @return bool False if the request was already claimed or doesn't exist
     */
    public function claimPushedAuthorizationRequest(string $reference): bool;
}
