<?php

/**
 * @author      Alex Bilbie <hello@alexbilbie.com>
 * @copyright   Copyright (c) Alex Bilbie
 * @license     http://mit-license.org/
 *
 * @link        https://github.com/thephpleague/oauth2-server
 */

declare(strict_types=1);

namespace League\OAuth2\Server\Entities\Traits;

/**
 * Default implementation of {@see \League\OAuth2\Server\Entities\DPoPBoundTokenInterface}.
 */
trait DPoPBoundTokenTrait
{
    /**
     * @var non-empty-string|null
     */
    protected ?string $dpopKeyThumbprint = null;

    /**
     * @param non-empty-string $keyThumbprint
     */
    public function setDPoPKeyThumbprint(string $keyThumbprint): void
    {
        $this->dpopKeyThumbprint = $keyThumbprint;
    }

    /**
     * @return non-empty-string|null
     */
    public function getDPoPKeyThumbprint(): ?string
    {
        return $this->dpopKeyThumbprint;
    }
}
