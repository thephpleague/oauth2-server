<?php

/**
 * @author      Hafez Divandari <hafezdivandari@gmail.com>
 * @copyright   Copyright (c) Alex Bilbie
 * @license     http://mit-license.org/
 *
 * @link        https://github.com/thephpleague/oauth2-server
 */

declare(strict_types=1);

namespace League\OAuth2\Server\AuthorizationValidators;

use League\OAuth2\Server\Exception\OAuthServerException;
use Psr\Http\Message\ServerRequestInterface;

/**
 * Resolves an access token string, whatever its format, to its claims.
 */
interface BearerTokenValidatorInterface
{
    /**
     * Parse and validate the given bearer token.
     *
     * The returned claims use the names of RFC 7519 and RFC 7662, section 2.2. "jti" must hold the
     * identifier known to the access token repository, and "client_id" the client the token was issued
     * to. When "client_id" is absent, the first "aud" value is taken as that client.
     *
     * Return "exp" and "nbf", as a DateTimeInterface or a Unix timestamp, if the token has such limits. The
     * introspection endpoint relies on them to report a token outside its validity period as inactive. A
     * validator for the revocation endpoint should accept such a token, or it cannot be revoked.
     *
     * @param non-empty-string $token
     *
     * @return array<non-empty-string, mixed>
     *
     * @throws OAuthServerException If the token is malformed, unknown or revoked, or outside its validity
     *                              period unless the validator tolerates that. Let any other failure, such
     *                              as an unavailable database, surface as its own exception.
     */
    public function validateBearerToken(ServerRequestInterface $request, string $token): array;
}
