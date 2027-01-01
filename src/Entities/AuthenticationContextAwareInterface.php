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

use League\OAuth2\Server\AuthenticationContext;

/**
 * Opt-in extension of {@see AccessTokenEntityInterface} for access tokens that
 * tell how and when the user authenticated (RFC 9470, section 6).
 *
 * The context is set before the token is passed to
 * AccessTokenRepositoryInterface::persistNewAccessToken(). AccessTokenTrait
 * adds it to the JWT as the `acr` and `auth_time` claims. An entity that builds
 * its token in another way has to make the values available to resource servers
 * itself.
 */
interface AuthenticationContextAwareInterface
{
    public function getAuthenticationContext(): ?AuthenticationContext;

    public function setAuthenticationContext(?AuthenticationContext $context): void;
}
