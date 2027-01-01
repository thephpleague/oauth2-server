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
 * Opt-in extension for access token entities that can be bound to a DPoP key. {@see Traits\DPoPBoundTokenTrait} implements it.
 *
 * Resource servers must be able to learn the thumbprint. {@see Traits\AccessTokenTrait} puts it in the JWT as
 * `cnf.jkt`. An entity that builds its own JWT has to add `"cnf": {"jkt": "..."}` itself, and for an opaque token it has
 * to be stored with the token and returned by the introspection endpoint. It is set before the token is persisted.
 *
 * @see https://www.rfc-editor.org/rfc/rfc9449#section-6
 */
interface DPoPBoundTokenInterface
{
    /**
     * Bind the token to a key.
     *
     * @param non-empty-string $keyThumbprint The base64url-encoded SHA-256 JWK thumbprint (RFC 7638) of the public key
     */
    public function setDPoPKeyThumbprint(string $keyThumbprint): void;

    /**
     * @return non-empty-string|null Null if the token is not bound to a key
     */
    public function getDPoPKeyThumbprint(): ?string;
}
