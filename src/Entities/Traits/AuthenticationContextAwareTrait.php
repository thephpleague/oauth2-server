<?php

/**
 * @author      Alex Bilbie <hello@alexbilbie.com>
 * @copyright   Copyright (c) Alex Bilbie
 * @license     http://mit-license.org/
 *
 * @link        https://github.com/thephpleague/oauth2-server
 */

declare(strict_types=1);

namespace League\OAuth2\Server\Entities\Traits;

use League\OAuth2\Server\AuthenticationContext;

/**
 * Implements {@see \League\OAuth2\Server\Entities\AuthenticationContextAwareInterface}.
 */
trait AuthenticationContextAwareTrait
{
    private ?AuthenticationContext $authenticationContext = null;

    public function getAuthenticationContext(): ?AuthenticationContext
    {
        return $this->authenticationContext;
    }

    public function setAuthenticationContext(?AuthenticationContext $context): void
    {
        $this->authenticationContext = $context;
    }
}
