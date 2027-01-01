<?php

/**
 * @author      Alex Bilbie <hello@alexbilbie.com>
 * @copyright   Copyright (c) Alex Bilbie
 * @license     http://mit-license.org/
 *
 * @link        https://github.com/thephpleague/oauth2-server
 */

declare(strict_types=1);

namespace League\OAuth2\Server\Metadata;

/**
 * Optional interface for grants that use the authorization endpoint, so that
 * the authorization server metadata (RFC 8414) can describe them.
 *
 * Every method must report the current configuration of the grant. A grant that
 * does not implement this interface still has its identifier published in
 * "grant_types_supported", but its response types, response modes and code
 * challenge methods have to be set on the metadata by the application.
 */
interface AuthorizationEndpointMetadataInterface
{
    /**
     * The "response_type" values the grant responds to.
     *
     * @return string[]
     */
    public function getSupportedResponseTypes(): array;

    /**
     * How the grant returns the authorization response, e.g. "query" or "fragment".
     *
     * @return string[]
     */
    public function getSupportedResponseModes(): array;

    /**
     * The PKCE "code_challenge_method" values the grant accepts, or an empty
     * array if the grant does not support PKCE.
     *
     * @return string[]
     */
    public function getSupportedCodeChallengeMethods(): array;
}
