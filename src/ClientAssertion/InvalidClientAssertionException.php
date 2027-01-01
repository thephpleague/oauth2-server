<?php

/**
 * @author      Alex Bilbie <hello@alexbilbie.com>
 * @copyright   Copyright (c) Alex Bilbie
 * @license     http://mit-license.org/
 *
 * @link        https://github.com/thephpleague/oauth2-server
 */

declare(strict_types=1);

namespace League\OAuth2\Server\ClientAssertion;

use RuntimeException;

/**
 * Says why an assertion was rejected. This is the previous exception of an `invalid_client` error, which itself says
 * nothing about the reason. It may end up in a log, so the message must not repeat anything of the request.
 *
 * @internal
 */
final class InvalidClientAssertionException extends RuntimeException
{
}
