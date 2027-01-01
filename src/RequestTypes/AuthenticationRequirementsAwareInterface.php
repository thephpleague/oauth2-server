<?php

/**
 * @author      Alex Bilbie <hello@alexbilbie.com>
 * @copyright   Copyright (c) Alex Bilbie
 * @license     http://mit-license.org/
 *
 * @link        https://github.com/thephpleague/oauth2-server
 */

declare(strict_types=1);

namespace League\OAuth2\Server\RequestTypes;

use League\OAuth2\Server\AuthenticationContext;
use League\OAuth2\Server\AuthenticationRequirements;

/**
 * Opt-in extension of {@see AuthorizationRequestInterface} for authorization
 * requests that carry the `acr_values` and `max_age` parameters, and the
 * authentication that took place in response (RFC 9470, sections 4 and 5).
 */
interface AuthenticationRequirementsAwareInterface
{
    /**
     * What the client asks of the authentication, or null if it does not ask
     * for anything.
     */
    public function getAuthenticationRequirements(): ?AuthenticationRequirements;

    public function setAuthenticationRequirements(?AuthenticationRequirements $requirements): void;

    public function getAuthenticationContext(): ?AuthenticationContext;

    /**
     * Report how and when the user authenticated. Report what really happened,
     * even if it is not what the client asked for: the grant then answers with
     * the `unmet_authentication_requirements` error.
     *
     * Always report both the acr and the time if they are known, whatever the
     * client asked for. A resource server cannot check a value that is missing
     * in the access token, and the user would have to authenticate again.
     */
    public function setAuthenticationContext(?AuthenticationContext $context): void;
}
