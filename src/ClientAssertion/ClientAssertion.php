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

use DateTimeImmutable;
use SensitiveParameter;

/**
 * The content of a client assertion. Nothing in it can be trusted before its signature has been verified.
 *
 * @internal
 */
final class ClientAssertion
{
    /**
     * @param non-empty-string  $clientId
     * @param non-empty-string  $id        The `jti`
     * @param DateTimeImmutable $expiresAt Until when the identifier has to be kept. The assertion is rejected because it
     *                                     has expired before that
     */
    public function __construct(
        public readonly string $clientId,
        public readonly string $id,
        public readonly DateTimeImmutable $expiresAt,
        public readonly string $algorithm,
        public readonly ?string $keyId,
        #[SensitiveParameter]
        public readonly string $signedData,
        #[SensitiveParameter]
        public readonly string $signature
    ) {
    }
}
