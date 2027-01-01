<?php

declare(strict_types=1);

namespace LeagueTests\Stubs;

use DateInterval;
use League\OAuth2\Server\Entities\AccessTokenEntityInterface;
use League\OAuth2\Server\Entities\ClientEntityInterface;
use League\OAuth2\Server\Entities\ScopeEntityInterface;
use LogicException;

/**
 * For grants that issue access tokens in their own way, without the checks of the library.
 */
trait OverriddenIssueAccessTokenTrait
{
    /**
     * @param ScopeEntityInterface[] $scopes
     */
    protected function issueAccessToken(
        DateInterval $accessTokenTTL,
        ClientEntityInterface $client,
        string|null $userIdentifier,
        array $scopes = []
    ): AccessTokenEntityInterface {
        throw new LogicException('An access token would be issued');
    }
}
