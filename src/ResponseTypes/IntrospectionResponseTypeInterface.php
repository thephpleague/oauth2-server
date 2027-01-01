<?php

/**
 * @author      Hafez Divandari <hafezdivandari@gmail.com>
 * @copyright   Copyright (c) Alex Bilbie
 * @license     http://mit-license.org/
 *
 * @link        https://github.com/thephpleague/oauth2-server
 */

declare(strict_types=1);

namespace League\OAuth2\Server\ResponseTypes;

use Psr\Http\Message\ResponseInterface;

interface IntrospectionResponseTypeInterface
{
    public function setActive(bool $active): void;

    /**
     * @param non-empty-string $tokenType
     */
    public function setTokenType(string $tokenType): void;

    /**
     * @param array<non-empty-string, mixed> $tokenData
     */
    public function setTokenData(array $tokenData): void;

    public function generateHttpResponse(ResponseInterface $response): ResponseInterface;
}
