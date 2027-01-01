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
 * Implements {@see \League\OAuth2\Server\Entities\MayActTokenInterface}.
 */
trait MayActTokenTrait
{
    /**
     * @var array<array-key, mixed>|null
     */
    private ?array $mayAct = null;

    /**
     * @return array<array-key, mixed>|null
     */
    public function getMayAct(): ?array
    {
        return $this->mayAct;
    }

    /**
     * @param array<array-key, mixed> $mayAct
     */
    public function setMayAct(array $mayAct): void
    {
        $this->mayAct = $mayAct;
    }
}
