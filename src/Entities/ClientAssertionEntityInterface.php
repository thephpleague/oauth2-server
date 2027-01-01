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
 * Opt-in extension of {@see ClientEntityInterface} for clients that authenticate with a JWT that they sign with their
 * private key (`private_key_jwt`).
 *
 * @see https://www.rfc-editor.org/rfc/rfc7523#section-2.2
 */
interface ClientAssertionEntityInterface extends ClientEntityInterface
{
    /**
     * Get the public keys that are registered for the client, or null if it authenticates in another way.
     *
     * Anything but null makes this the only way the client can authenticate: it can neither use a secret nor act as a
     * public client, and ClientRepositoryInterface::validateClient() is not called for it. isConfidential() should
     * return true. Base the decision on the registered method, not on whether there are keys: an empty list means that
     * the client cannot authenticate, which is right if its keys got lost or have been withdrawn.
     *
     * Each element is a JSON Web Key as an array, such as the elements of `keys` in a JWK Set:
     *
     *     [['kty' => 'EC', 'crv' => 'P-256', 'x' => '...', 'y' => '...', 'kid' => '2026-11']]
     *
     * Return several keys to let the client change its key, and give each of them a `kid`. The members `alg`, `use` and
     * `key_ops` are respected. Elements that are not usable public keys are skipped.
     *
     * If the client registered a `jwks_uri`, the application has to fetch and cache it. The library never does, as the
     * URL could point to an internal service.
     *
     * @return array<array-key, mixed>|null
     */
    public function getClientAssertionKeys(): ?array;
}
