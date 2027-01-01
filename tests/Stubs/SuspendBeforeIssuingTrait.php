<?php

declare(strict_types=1);

namespace LeagueTests\Stubs;

use DateInterval;
use Fiber;
use League\OAuth2\Server\Entities\AccessTokenEntityInterface;
use League\OAuth2\Server\Entities\ClientEntityInterface;
use League\OAuth2\Server\Entities\ScopeEntityInterface;

/**
 * A grant that waits for I/O before it issues an access token. Another request can run in the meantime.
 */
trait SuspendBeforeIssuingTrait
{
    /**
     * @param ScopeEntityInterface[] $scopes
     */
    protected function issueAccessToken(
        DateInterval $accessTokenTTL,
        ClientEntityInterface $client,
        ?string $userIdentifier,
        array $scopes = []
    ): AccessTokenEntityInterface {
        Fiber::suspend();

        return parent::issueAccessToken($accessTokenTTL, $client, $userIdentifier, $scopes);
    }
}
