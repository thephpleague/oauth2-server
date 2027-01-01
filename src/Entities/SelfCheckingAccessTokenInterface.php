<?php

/**
 * @author      Alex Bilbie <hello@alexbilbie.com>
 * @copyright   Copyright (c) Alex Bilbie
 * @license     http://mit-license.org/
 *
 * @link        https://github.com/thephpleague/oauth2-server
 */

declare(strict_types=1);

namespace League\OAuth2\Server\Entities;

use LogicException;

/**
 * Optional extension of {@see AccessTokenEntityInterface} for access tokens
 * that cannot always be issued, because something may be missing or invalid.
 *
 * Grants ask before they revoke old tokens or store new ones. Without this
 * interface the error is only noticed when the response is generated, and a
 * client that refreshes its tokens has lost them by then.
 */
interface SelfCheckingAccessTokenInterface
{
    /**
     * Called when everything is set on the token, including an identifier.
     * This may happen more than once, and for a token that is never issued.
     *
     * @throws LogicException If toString() would fail
     */
    public function assertCanBeIssued(): void;
}
