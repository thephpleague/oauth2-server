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

/**
 * The token type identifiers of RFC 8693, section 3. Other URIs may be used
 * for other types.
 */
final class TokenType
{
    /**
     * An access token issued by this authorization server
     */
    public const ACCESS_TOKEN = 'urn:ietf:params:oauth:token-type:access_token';

    /**
     * A refresh token issued by this authorization server
     */
    public const REFRESH_TOKEN = 'urn:ietf:params:oauth:token-type:refresh_token';

    /**
     * An OpenID Connect ID token
     */
    public const ID_TOKEN = 'urn:ietf:params:oauth:token-type:id_token';

    /**
     * A base64url-encoded SAML 1.1 assertion
     */
    public const SAML1 = 'urn:ietf:params:oauth:token-type:saml1';

    /**
     * A base64url-encoded SAML 2.0 assertion
     */
    public const SAML2 = 'urn:ietf:params:oauth:token-type:saml2';

    /**
     * Any JSON Web Token, for example one issued by another server
     */
    public const JWT = 'urn:ietf:params:oauth:token-type:jwt';
}
