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
 * Optional addition to DeviceCodeRepositoryInterface that makes device codes strictly single use.
 *
 * isDeviceCodeRevoked() and revokeDeviceCode() are separate calls, so two concurrent requests can both see an unused code.
 * If the device code repository also implements this interface, only the request that claims the code gets tokens.
 */
interface DeviceCodeClaimRepositoryInterface
{
    /**
     * Atomically mark the device code as used. Of any number of concurrent calls, only one may return true.
     *
     * This has to be a single atomic operation that is visible to other requests at once, not a read followed by a
     * write. With SQL that is typically one statement, returning whether it changed exactly one row:
     *
     *     UPDATE device_codes SET revoked = 1 WHERE id = ? AND revoked = 0
     *
     * It is called right before the tokens are issued, when the user has approved the request and the rest of it has
     * been validated. After a successful claim isDeviceCodeRevoked() must return true. revokeDeviceCode() is still
     * called once the tokens have been issued. If issuing them fails the code stays used, and the client has to start a
     * new device authorization request.
     *
     * persistDeviceCode() must not make a claimed code usable again. It also stores the time of each poll for a pending
     * code, and the code may be approved and claimed between reading and storing it. So it must not write the revoked
     * column of an existing code, nor replace a decision of the user with that of an entity without a user.
     *
     * @return bool False if the code was already used, was revoked or doesn't exist
     */
    public function claimDeviceCode(string $codeId): bool;
}
