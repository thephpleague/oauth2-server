<?php

/**
 * @author      Alex Bilbie <hello@alexbilbie.com>
 * @copyright   Copyright (c) Alex Bilbie
 * @license     http://mit-license.org/
 *
 * @link        https://github.com/thephpleague/oauth2-server
 */

declare(strict_types=1);

namespace League\OAuth2\Server\DPoP;

use DateTimeImmutable;

/**
 * A DPoP proof that has passed the checks of {@see DPoPProofValidator}.
 */
final class DPoPProof
{
    /**
     * @param non-empty-string      $id            Identifies the proof for {@see DPoPProofValidator::claim()}
     * @param non-empty-string      $keyThumbprint The SHA-256 JWK thumbprint (`jkt`) of the key that signed the proof
     * @param DateTimeImmutable     $expiresAt     Until when the identifier has to be kept. The proof is rejected because
     *                                             of its age before that
     * @param non-empty-string|null $nonce         The nonce, if the server requires one
     */
    public function __construct(
        public readonly string $id,
        public readonly string $keyThumbprint,
        public readonly DateTimeImmutable $expiresAt,
        public readonly ?string $nonce = null
    ) {
    }
}
