<?php

declare(strict_types=1);

namespace LeagueTests\TokenExchange;

use DateInterval;
use InvalidArgumentException;
use League\OAuth2\Server\TokenExchange\TokenExchangeApproval;
use League\OAuth2\Server\TokenExchange\ValidatedToken;
use PHPUnit\Framework\TestCase;

class TokenExchangeApprovalTest extends TestCase
{
    public function testApprovalIsImmutableAndAllowsNothingExtraByDefault(): void
    {
        $approval = TokenExchangeApproval::impersonation();
        $approval->withScopesBeyondSubjectToken(['a']);
        $approval->withResources(['https://example.com']);
        $approval->withoutResourceRestriction();
        $approval->withLifetimeBeyondSubjectToken();
        $approval->withClientAsSubject();
        $approval->withSenderConstrainedTokensAccepted();

        self::assertFalse($approval->isDelegation());
        self::assertSame([], $approval->getScopesBeyondSubjectToken());
        self::assertNull($approval->getResources());
        self::assertNull($approval->getMaxLifetime());
        self::assertFalse($approval->isResourceRestrictionRemoved());
        self::assertFalse($approval->isLifetimeBeyondSubjectTokenAllowed());
        self::assertFalse($approval->isClientAsSubjectAllowed());
        self::assertFalse($approval->areSenderConstrainedTokensAccepted());
        self::assertTrue(TokenExchangeApproval::delegation()->isDelegation());
    }

    public function testTheLastResourceDecisionCounts(): void
    {
        $approval = TokenExchangeApproval::impersonation()->withoutResourceRestriction()->withResources(['a']);

        self::assertFalse($approval->isResourceRestrictionRemoved());
        self::assertSame(['a'], $approval->getResources());
        self::assertNull($approval->withoutResourceRestriction()->getResources());
    }

    public function testEmptyResourceListIsRefused(): void
    {
        $this->expectException(InvalidArgumentException::class);

        TokenExchangeApproval::impersonation()->withResources([]);
    }

    public function testEmptyResourceIsRefused(): void
    {
        $this->expectException(InvalidArgumentException::class);

        TokenExchangeApproval::impersonation()->withResources(['']);
    }

    public function testLifetimeMustBePositive(): void
    {
        $this->expectException(InvalidArgumentException::class);

        TokenExchangeApproval::impersonation()->withMaxLifetime(new DateInterval('PT0S'));
    }

    public function testValidatedTokenNeedsASubject(): void
    {
        $this->expectException(InvalidArgumentException::class);

        new ValidatedToken('');
    }
}
