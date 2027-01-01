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

use League\OAuth2\Server\Entities\AccessTokenEntityInterface;

/**
 * Optional addition to RefreshTokenRepositoryInterface that decides per token whether a refresh token is issued.
 *
 * The refresh token repository itself has to implement this interface. An implementation in another class is not used.
 *
 * @see https://www.rfc-editor.org/rfc/rfc9700#section-4.14.2
 */
interface RefreshTokenPolicyInterface
{
    /**
     * Whether the client may have a refresh token to go with this access token.
     *
     * The answer can only withhold a refresh token. Clients that may not use the refresh_token grant never get one, and
     * this method is not called for them. If it returns false, no refresh token is created or persisted, and the
     * response only has the access token.
     *
     * It is also called when a refresh token is used, before a new one is created. If rotation is turned off with
     * revokeRefreshTokens(false), the used refresh token stays valid. Then this method also decides about that token: if
     * it returns false for its scopes, the token is revoked, because the client could simply continue with it otherwise.
     * So it may be called twice on a refresh.
     *
     * With rotation, this ends the session, because only one refresh token is valid at a time. Without rotation, the
     * grant does not know the other refresh tokens that were issued in the same session. Each of them still gives one
     * access token when it is used, and is only revoked then. To end such a session at once, revoke all of its refresh
     * tokens in the repository.
     *
     * To issue refresh tokens only to clients with a certain scope, such as offline_access:
     *
     *     return in_array('offline_access', $scopeIdentifiers, true);
     *
     * @param AccessTokenEntityInterface $accessToken      The access token, which has already been persisted
     * @param string[]                   $scopeIdentifiers The scopes of the refresh token that this is about. Use these
     *                                                     and not the scopes of the access token: a client may ask for
     *                                                     fewer on a refresh (RFC 6749, section 6), but the refresh
     *                                                     token that it used still has all of them
     * @param string                     $grantType        The grant type of the current request. This is refresh_token
     *                                                     on a refresh, whatever the original grant was
     */
    public function shouldIssueRefreshToken(
        AccessTokenEntityInterface $accessToken,
        array $scopeIdentifiers,
        string $grantType
    ): bool;
}
