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

/**
 * Optional addition to RefreshTokenRepositoryInterface that makes rotated refresh tokens strictly single use.
 *
 * isRefreshTokenRevoked() and revokeRefreshToken() are separate calls, so two concurrent requests can both see an unused
 * token. If the refresh token repository also implements this interface, only the request that claims the token gets new
 * tokens. It is not used when rotation is turned off with revokeRefreshTokens(false).
 *
 * @see https://www.rfc-editor.org/rfc/rfc9700#section-4.14.2
 */
interface RefreshTokenClaimRepositoryInterface
{
    /**
     * Atomically mark the refresh token as used. Of any number of concurrent calls, only one may return true.
     *
     * This has to be a single atomic operation that is visible to other requests at once, not a read followed by a
     * write. With SQL that is typically one statement, returning whether it changed exactly one row:
     *
     *     UPDATE refresh_tokens SET revoked = 1 WHERE id = ? AND revoked = 0
     *
     * It is called right before the new tokens are issued, when the rest of the request has been validated. After a
     * successful claim isRefreshTokenRevoked() must return true. revokeRefreshToken() is still called afterwards.
     *
     * @return bool False if the token was already used, was revoked or doesn't exist
     */
    public function claimRefreshToken(string $tokenId): bool;
}
