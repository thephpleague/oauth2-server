<?php

/**
 * @author      Alex Bilbie <hello@alexbilbie.com>
 * @copyright   Copyright (c) Alex Bilbie
 * @license     http://mit-license.org/
 *
 * @link        https://github.com/thephpleague/oauth2-server
 */

declare(strict_types=1);

namespace League\OAuth2\Server\ResponseTypes;

/**
 * Optional extension for response types that can be used with the token exchange
 * grant, whose response must have the `issued_token_type` parameter.
 */
interface IssuedTokenTypeAwareInterface
{
    /**
     * The response has to include the scope too, which RFC 8693, section 2.2.1 requires if it is not the requested
     * one.
     *
     * @param string $issuedTokenType A token type identifier (RFC 8693, section 3)
     */
    public function setIssuedTokenType(string $issuedTokenType): void;
}
