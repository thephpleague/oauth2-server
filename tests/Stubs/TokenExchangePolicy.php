<?php

declare(strict_types=1);

namespace LeagueTests\Stubs;

use Closure;
use League\OAuth2\Server\TokenExchange\TokenExchangeApproval;
use League\OAuth2\Server\TokenExchange\TokenExchangePolicyInterface;
use League\OAuth2\Server\TokenExchange\TokenExchangeRequest;

class TokenExchangePolicy implements TokenExchangePolicyInterface
{
    public ?TokenExchangeRequest $request = null;

    /**
     * @param Closure(TokenExchangeRequest): ?TokenExchangeApproval $decide
     */
    public function __construct(private Closure $decide)
    {
    }

    public function authorize(TokenExchangeRequest $request): ?TokenExchangeApproval
    {
        $this->request = $request;

        return ($this->decide)($request);
    }
}
