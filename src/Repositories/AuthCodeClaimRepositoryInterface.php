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
 * Optional addition to AuthCodeRepositoryInterface that makes authorization codes strictly single use.
 *
 * isAuthCodeRevoked() and revokeAuthCode() are separate calls, so two concurrent requests can both see an unused code.
 * If the auth code repository also implements this interface, only the request that claims the code gets tokens.
 *
 * @see https://www.rfc-editor.org/rfc/rfc6749#section-10.5
 */
interface AuthCodeClaimRepositoryInterface
{
    /**
     * Atomically mark the authorization code as used. Of any number of concurrent calls, only one may return true.
     *
     * This has to be a single atomic operation that is visible to other requests at once, not a read followed by a
     * write. With SQL that is typically one statement, returning whether it changed exactly one row:
     *
     *     UPDATE auth_codes SET revoked = 1 WHERE id = ? AND revoked = 0
     *
     * It is called right before the tokens are issued, when the rest of the request has been validated. After a
     * successful claim isAuthCodeRevoked() must return true. revokeAuthCode() is still called once the tokens have been
     * issued. If issuing them fails the code stays used, and the client has to start a new authorization request.
     *
     * @return bool False if the code was already used, was revoked or doesn't exist
     */
    public function claimAuthCode(string $codeId): bool;
}
