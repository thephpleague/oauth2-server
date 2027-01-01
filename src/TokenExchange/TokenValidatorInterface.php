<?php

/**
 * @author      Alex Bilbie <hello@alexbilbie.com>
 * @copyright   Copyright (c) Alex Bilbie
 * @license     http://mit-license.org/
 *
 * @link        https://github.com/thephpleague/oauth2-server
 */

declare(strict_types=1);

namespace League\OAuth2\Server\TokenExchange;

use League\OAuth2\Server\Exception\OAuthServerException;
use Psr\Http\Message\ServerRequestInterface;
use SensitiveParameter;

/**
 * Validates the subject and actor tokens of one token type.
 */
interface TokenValidatorInterface
{
    /**
     * An implementation has to do everything the token type asks for: verify the signature with a key and an
     * algorithm it trusts, the validity period, the issuer, whether the token is revoked, and that it really is of
     * this type. A token of another issuer must also name this authorization server as its audience.
     *
     * The subject of the result has to be an identifier of this server. Map the subjects of other issuers, whose
     * identifiers may be the same as those of other users here.
     *
     * @param non-empty-string $token
     *
     * @throws OAuthServerException If the token is not valid. The client gets an `invalid_request` error, and the
     *                              exception is its previous one. Let other failures, such as an unavailable
     *                              database, surface as their own exception.
     */
    public function validateToken(
        #[SensitiveParameter]
        string $token,
        ServerRequestInterface $request
    ): ValidatedToken;
}
