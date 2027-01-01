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

/**
 * Optional extension for access token entities that can name the party that may
 * act for the subject (RFC 8693, section 4.4). The token exchange grant needs it
 * if a subject token has the `may_act` claim, because the new token must have
 * the same one.
 *
 * Set it in an override of AbstractGrant::prepareAccessToken() of the grant that
 * issues the token. It is kept when the token is refreshed.
 *
 * With AccessTokenTrait, the value is added to the token as the `may_act` claim.
 * An entity with its own toString() method must add it itself.
 */
interface MayActTokenInterface
{
    /**
     * @return array<array-key, mixed>|null
     */
    public function getMayAct(): ?array;

    /**
     * @param array<array-key, mixed> $mayAct The claims that identify the party, such as `sub` or `client_id`
     */
    public function setMayAct(array $mayAct): void;
}
