<?php

/**
 * @author      Alex Bilbie <hello@alexbilbie.com>
 * @copyright   Copyright (c) Alex Bilbie
 * @license     http://mit-license.org/
 *
 * @link        https://github.com/thephpleague/oauth2-server
 */

declare(strict_types=1);

namespace League\OAuth2\Server\Grant;

use DateInterval;
use DateTimeImmutable;
use InvalidArgumentException;
use League\OAuth2\Server\Entities\AccessTokenEntityInterface;
use League\OAuth2\Server\Entities\ClientEntityInterface;
use League\OAuth2\Server\Entities\DelegatedTokenInterface;
use League\OAuth2\Server\Entities\MayActTokenInterface;
use League\OAuth2\Server\Entities\ResourceRestrictedTokenInterface;
use League\OAuth2\Server\Entities\ScopeEntityInterface;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\RequestEvent;
use League\OAuth2\Server\ResponseTypes\IssuedTokenTypeAwareInterface;
use League\OAuth2\Server\ResponseTypes\ResponseTypeInterface;
use League\OAuth2\Server\TokenExchange\Actor;
use League\OAuth2\Server\TokenExchange\TargetParameters;
use League\OAuth2\Server\TokenExchange\TokenExchangeApproval;
use League\OAuth2\Server\TokenExchange\TokenExchangedEvent;
use League\OAuth2\Server\TokenExchange\TokenExchangePolicyInterface;
use League\OAuth2\Server\TokenExchange\TokenExchangeRequest;
use League\OAuth2\Server\TokenExchange\TokenType;
use League\OAuth2\Server\TokenExchange\TokenValidatorInterface;
use League\OAuth2\Server\TokenExchange\ValidatedToken;
use LogicException;
use Psr\Http\Message\ServerRequestInterface;

use function array_diff;
use function array_key_exists;
use function array_map;
use function array_unique;
use function array_values;
use function explode;
use function implode;
use function in_array;
use function sprintf;

/**
 * Token exchange grant (RFC 8693).
 *
 * Nothing can be exchanged until the application enables at least one subject
 * token type, and its policy approves the request. The new token is always an
 * access token, and no refresh token is issued: refreshing would lose the actor
 * and outlive the subject token.
 *
 * Revoking the subject token does not revoke the tokens that were issued for it.
 * If that is needed, store which token each one comes from with a listener for
 * the TokenExchangedEvent, and revoke them together.
 *
 * @phpstan-type Restrictions array{
 *     expiry: DateTimeImmutable|null,
 *     actor: Actor|null,
 *     mayAct: array<array-key, mixed>|null,
 *     resources: list<non-empty-string>
 * }
 */
class TokenExchangeGrant extends AbstractGrant
{
    /**
     * @var array<string, TokenValidatorInterface>
     */
    private array $subjectTokenValidators = [];

    /**
     * @var array<string, TokenValidatorInterface>
     */
    private array $actorTokenValidators = [];

    private bool $publicClientsAllowed = false;

    private int $maxActorChainLength = 5;

    /**
     * What to apply to the access token that is being issued
     *
     * @var Restrictions|null
     */
    private ?array $restrictions = null;

    public function __construct(private TokenExchangePolicyInterface $policy)
    {
    }

    /**
     * Accept tokens of this type as `subject_token`.
     *
     * @param string $tokenType A token type identifier, see TokenType
     */
    public function enableSubjectTokenType(string $tokenType, TokenValidatorInterface $validator): void
    {
        $this->subjectTokenValidators[$tokenType] = $validator;
    }

    /**
     * Accept tokens of this type as `actor_token`. Requests with an actor token are refused otherwise.
     *
     * @param string $tokenType A token type identifier, see TokenType
     */
    public function enableActorTokenType(string $tokenType, TokenValidatorInterface $validator): void
    {
        $this->actorTokenValidators[$tokenType] = $validator;
    }

    /**
     * Let clients exchange tokens without authentication.
     *
     * Anyone who gets hold of a token can then exchange it for others, by using the identifier of a public client
     * (RFC 8693, section 2.1).
     */
    public function allowPublicClients(): void
    {
        $this->publicClientsAllowed = true;
    }

    /**
     * The number of actors that the `act` claim of a new token may have, prior ones included.
     */
    public function setMaxActorChainLength(int $length): void
    {
        if ($length < 1) {
            throw new InvalidArgumentException('The chain must have room for at least one actor');
        }

        $this->maxActorChainLength = $length;
    }

    /**
     * {@inheritdoc}
     */
    public function respondToAccessTokenRequest(
        ServerRequestInterface $request,
        ResponseTypeInterface $responseType,
        DateInterval $accessTokenTTL
    ): ResponseTypeInterface {
        $client = $this->validateClient($request);

        if (!$client->isConfidential() && !$this->publicClientsAllowed) {
            throw OAuthServerException::unauthorizedClient('Public clients cannot exchange tokens');
        }

        if (!$responseType instanceof IssuedTokenTypeAwareInterface) {
            throw $this->misconfigured('The response type must implement ' . IssuedTokenTypeAwareInterface::class);
        }

        $requestedTokenType = $this->getRequestParameter('requested_token_type', $request, TokenType::ACCESS_TOKEN);

        if ($requestedTokenType !== TokenType::ACCESS_TOKEN) {
            throw OAuthServerException::invalidRequest('requested_token_type', 'Only access tokens can be requested');
        }

        $subjectToken = $this->validateToken('subject_token', $this->subjectTokenValidators, $request)
            ?? throw OAuthServerException::invalidRequest('subject_token');
        $actorToken = $this->validateToken('actor_token', $this->actorTokenValidators, $request);
        $scopes = $this->finalizeExchangeScopes($request, $client, $subjectToken);

        $exchange = new TokenExchangeRequest(
            $request,
            $client,
            (string) $this->getRequestParameter('subject_token_type', $request),
            $subjectToken,
            $this->getRequestParameter('actor_token_type', $request),
            $actorToken,
            TargetParameters::getResources($request),
            TargetParameters::getAudiences($request),
            array_map(static fn (ScopeEntityInterface $scope): string => $scope->getIdentifier(), $scopes)
        );

        $this->assertActorAllowed($exchange);

        $approval = $this->policy->authorize($exchange);

        if ($approval === null) {
            throw OAuthServerException::invalidRequest('subject_token', 'The token exchange is not allowed');
        }

        $this->assertSenderConstraint($exchange, $approval);

        $userIdentifier = $this->resolveUserIdentifier($exchange, $approval);
        $scopes = $this->resolveScopes($exchange, $approval, $scopes);

        $restrictions = [
            'expiry' => $this->resolveExpiry($exchange, $approval),
            'actor' => $this->resolveActor($exchange, $approval),
            // Otherwise a second exchange would get around the statement of the subject token
            'mayAct' => $subjectToken->getMayAct(),
            'resources' => $this->resolveResourceRestriction($exchange, $approval),
        ];
        $this->restrictions = $restrictions;

        try {
            $accessToken = $this->issueAccessToken($accessTokenTTL, $client, $userIdentifier, $scopes);
        } finally {
            $this->restrictions = null;
        }

        // An override of issueAccessToken() may have left something out
        $this->assertRestrictionsApplied($accessToken, $restrictions);

        $this->getEmitter()->emit(new TokenExchangedEvent(RequestEvent::ACCESS_TOKEN_ISSUED, $exchange, $accessToken));

        $responseType->setAccessToken($accessToken);
        $responseType->setIssuedTokenType(TokenType::ACCESS_TOKEN);

        return $responseType;
    }

    /**
     * {@inheritdoc}
     */
    public function getIdentifier(): string
    {
        return 'urn:ietf:params:oauth:grant-type:token-exchange';
    }

    /**
     * @param array<string, TokenValidatorInterface> $validators
     *
     * @throws OAuthServerException
     *
     * @return ValidatedToken|null Null if there is neither a token nor a token type
     */
    private function validateToken(
        string $parameter,
        array $validators,
        ServerRequestInterface $request
    ): ?ValidatedToken {
        $token = $this->getRequestParameter($parameter, $request);
        $tokenType = $this->getRequestParameter($parameter . '_type', $request);

        if ($token === null && $tokenType === null) {
            return null;
        }

        // RFC 8693, section 2.1: the type is required with the token, and must not be there without it
        if ($token === null) {
            throw OAuthServerException::invalidRequest($parameter);
        }

        if ($tokenType === null) {
            throw OAuthServerException::invalidRequest($parameter . '_type');
        }

        if (!array_key_exists($tokenType, $validators)) {
            throw OAuthServerException::invalidRequest($parameter . '_type', 'The token type is not supported');
        }

        try {
            $validated = $validators[$tokenType]->validateToken($token, $request);
        } catch (OAuthServerException $exception) {
            if ($exception->getHttpStatusCode() >= 500) {
                throw $exception;
            }

            // RFC 8693, section 2.2.2 wants this error for every token that is not valid
            throw OAuthServerException::invalidRequest(
                $parameter,
                sprintf('The `%s` is not valid', $parameter),
                $exception
            );
        }

        $expiry = $validated->getExpiryDateTime();

        // In whole seconds, because the lifetime of the new token is calculated from it
        if ($expiry !== null && $expiry->getTimestamp() <= (new DateTimeImmutable())->getTimestamp()) {
            throw OAuthServerException::invalidRequest($parameter, sprintf('The `%s` is not valid', $parameter));
        }

        return $validated;
    }

    /**
     * Respect the statement of the subject token about who may act for the subject (RFC 8693, section 4.4).
     *
     * All members have to match. A member that cannot be compared, such as an email address, may be what tells two
     * parties apart. For the same reason a client has to be named with its `client_id`.
     *
     * @throws OAuthServerException
     */
    private function assertActorAllowed(TokenExchangeRequest $exchange): void
    {
        // The `act` claim has room for one chain only. Leaving this one out would hide who really acts.
        if ($exchange->getActorToken()?->getActor() !== null) {
            throw OAuthServerException::invalidRequest(
                'actor_token',
                'The `actor_token` must not be the result of a delegation'
            );
        }

        $mayAct = $exchange->getSubjectToken()->getMayAct();

        if ($mayAct === null) {
            return;
        }

        $actor = $exchange->getActor()->getClaims();
        $matches = $mayAct !== [] && array_key_exists('client_id', $mayAct) === array_key_exists('client_id', $actor);

        foreach ($mayAct as $name => $value) {
            $matches = $matches && array_key_exists($name, $actor) && $actor[$name] === $value;
        }

        if (!$matches) {
            throw OAuthServerException::invalidRequest(
                $exchange->getActorToken() === null ? 'subject_token' : 'actor_token',
                'The subject token does not allow this party to act for the subject'
            );
        }
    }

    /**
     * @throws OAuthServerException
     */
    private function assertSenderConstraint(TokenExchangeRequest $exchange, TokenExchangeApproval $approval): void
    {
        if ($approval->areSenderConstrainedTokensAccepted()) {
            return;
        }

        foreach (['subject_token' => $exchange->getSubjectToken(), 'actor_token' => $exchange->getActorToken()] as $parameter => $token) {
            if ($token?->getConfirmation() !== null) {
                throw OAuthServerException::invalidRequest(
                    $parameter,
                    sprintf('The `%s` is bound to a key and cannot be exchanged', $parameter)
                );
            }
        }
    }

    /**
     * @throws OAuthServerException
     *
     * @return non-empty-string|null
     */
    private function resolveUserIdentifier(TokenExchangeRequest $exchange, TokenExchangeApproval $approval): ?string
    {
        $subjectToken = $exchange->getSubjectToken();

        if (!$subjectToken->representsClient()) {
            // The `sub` and `aud` of the new token would be the same, as in a token the client got for itself
            if ($subjectToken->getSubject() === $exchange->getClient()->getIdentifier()) {
                throw OAuthServerException::invalidRequest(
                    'subject_token',
                    'The subject has the same identifier as the client'
                );
            }

            return $subjectToken->getSubject();
        }

        // The client exchanges its own token, and stays the subject
        if ($subjectToken->getClientIdentifier() === $exchange->getClient()->getIdentifier()) {
            return null;
        }

        // The entity can only name another client as if it were a user, who might really exist
        if (!$approval->isClientAsSubjectAllowed()) {
            throw OAuthServerException::invalidRequest(
                'subject_token',
                'The subject token was issued to another client for itself'
            );
        }

        return $subjectToken->getSubject();
    }

    /**
     * The repository may add scopes, so this has to come before the policy and the comparison with the subject token.
     *
     * @throws OAuthServerException
     *
     * @return list<ScopeEntityInterface>
     */
    private function finalizeExchangeScopes(
        ServerRequestInterface $request,
        ClientEntityInterface $client,
        ValidatedToken $subjectToken
    ): array {
        $scopes = $this->getRequestedScopes($request) ?? $subjectToken->getScopes();

        return array_values($this->scopeRepository->finalizeScopes(
            $this->validateScopes(array_unique($scopes)),
            $this->getIdentifier(),
            $client,
            $subjectToken->representsClient() ? null : $subjectToken->getSubject()
        ));
    }

    /**
     * @throws OAuthServerException
     *
     * @return list<string>|null Null if the client did not ask for specific scopes
     */
    private function getRequestedScopes(ServerRequestInterface $request): ?array
    {
        $scope = $this->getRequestParameter('scope', $request);

        return $scope === null ? null : array_values(array_diff(explode(self::SCOPE_DELIMITER_STRING, $scope), ['']));
    }

    /**
     * @param list<ScopeEntityInterface> $scopes
     *
     * @throws OAuthServerException
     *
     * @return list<ScopeEntityInterface>
     */
    private function resolveScopes(TokenExchangeRequest $exchange, TokenExchangeApproval $approval, array $scopes): array
    {
        $requested = $this->getRequestedScopes($exchange->getServerRequest()) ?? $exchange->getSubjectToken()->getScopes();
        $allowed = [...$exchange->getSubjectToken()->getScopes(), ...$approval->getScopesBeyondSubjectToken()];
        $resolved = [];

        foreach ($scopes as $scope) {
            $identifier = $scope->getIdentifier();

            if (!$approval->isWithinScopeLimit($identifier)) {
                continue;
            }

            if (in_array($identifier, $allowed, true)) {
                $resolved[] = $scope;
            } elseif (in_array($identifier, $requested, true)) {
                throw OAuthServerException::invalidScope($identifier);
            }

            // Otherwise the scope repository has added it, and the client does not expect it
        }

        // A token without scopes may mean something else than a token with fewer scopes
        if ($resolved === [] && $requested !== []) {
            throw OAuthServerException::invalidScope(implode(self::SCOPE_DELIMITER_STRING, $requested));
        }

        return $resolved;
    }

    /**
     * @return DateTimeImmutable|null The latest expiry date, or null if only the lifetime set on the server applies
     */
    private function resolveExpiry(TokenExchangeRequest $exchange, TokenExchangeApproval $approval): ?DateTimeImmutable
    {
        $expiry = $approval->isLifetimeBeyondSubjectTokenAllowed()
            ? null
            : $exchange->getSubjectToken()->getExpiryDateTime();
        $maxLifetime = $approval->getMaxLifetime();

        if ($maxLifetime !== null) {
            $maxExpiry = (new DateTimeImmutable())->add($maxLifetime);
            $expiry = $expiry === null || $maxExpiry < $expiry ? $maxExpiry : $expiry;
        }

        return $expiry;
    }

    /**
     * @throws OAuthServerException
     */
    private function resolveActor(TokenExchangeRequest $exchange, TokenExchangeApproval $approval): ?Actor
    {
        $actor = $exchange->getSubjectToken()->getActor();

        if ($approval->isDelegation()) {
            $actor = $exchange->getActor()->withPreviousActor($actor);
        }

        if ($actor !== null && $actor->getDepth() > $this->maxActorChainLength) {
            throw OAuthServerException::invalidRequest('subject_token', 'The chain of delegation is too long');
        }

        return $actor;
    }

    /**
     * @throws OAuthServerException
     *
     * @return list<non-empty-string>
     */
    private function resolveResourceRestriction(TokenExchangeRequest $exchange, TokenExchangeApproval $approval): array
    {
        if ($approval->isResourceRestrictionRemoved()) {
            return [];
        }

        if ($approval->getResources() !== null) {
            return $approval->getResources();
        }

        if ($exchange->getAudiences() !== []) {
            throw OAuthServerException::invalidTarget('The requested `audience` is not supported');
        }

        $granted = $exchange->getSubjectToken()->getResources();
        $requested = $exchange->getResources();

        if ($granted !== [] && array_diff($requested, $granted) !== []) {
            throw OAuthServerException::invalidTarget('The subject token is not valid for the requested `resource`');
        }

        return $requested === [] ? $granted : $requested;
    }

    /**
     * {@inheritdoc}
     *
     * An override of issueAccessToken() has to call this before it stores the token. Otherwise the client gets an error,
     * but only after an access token without the restrictions has been stored.
     */
    protected function prepareAccessToken(AccessTokenEntityInterface $accessToken): void
    {
        parent::prepareAccessToken($accessToken);

        if ($this->restrictions === null) {
            return;
        }

        ['expiry' => $expiry, 'actor' => $actor, 'mayAct' => $mayAct, 'resources' => $resources] = $this->restrictions;

        if ($expiry !== null && $expiry < $accessToken->getExpiryDateTime()) {
            $accessToken->setExpiryDateTime($expiry);
        }

        if ($actor !== null) {
            if (!$accessToken instanceof DelegatedTokenInterface) {
                throw $this->misconfigured(
                    'The access token entity must implement ' . DelegatedTokenInterface::class . ' to support delegation'
                );
            }

            $accessToken->setActor($actor);
        }

        if ($mayAct !== null) {
            if (!$accessToken instanceof MayActTokenInterface) {
                throw $this->misconfigured(
                    'The access token entity must implement ' . MayActTokenInterface::class
                    . ' to keep the `may_act` claim of the subject token'
                );
            }

            $accessToken->setMayAct($mayAct);
        }

        if ($resources !== []) {
            if (!$accessToken instanceof ResourceRestrictedTokenInterface) {
                throw $this->misconfigured(
                    'The access token entity must implement ' . ResourceRestrictedTokenInterface::class
                    . ', unless the policy approves a token without resource restriction'
                );
            }

            $accessToken->setResources($resources);
        }

        // Before the token is stored
        $this->assertRestrictionsApplied($accessToken, $this->restrictions);
    }

    /**
     * Otherwise the token would outlive the subject token, hide the actor or be valid for every resource.
     *
     * A value that is not part of this exchange is an error too, because it might belong to another one.
     *
     * @param Restrictions $restrictions
     *
     * @throws OAuthServerException
     */
    private function assertRestrictionsApplied(AccessTokenEntityInterface $accessToken, array $restrictions): void
    {
        ['expiry' => $expiry, 'actor' => $actor, 'mayAct' => $mayAct, 'resources' => $resources] = $restrictions;

        $issuedActor = $accessToken instanceof DelegatedTokenInterface ? $accessToken->getActor() : null;
        $issuedMayAct = $accessToken instanceof MayActTokenInterface ? $accessToken->getMayAct() : null;
        $issuedResources = $accessToken instanceof ResourceRestrictedTokenInterface ? $accessToken->getResources() : [];

        if (
            ($expiry !== null && $accessToken->getExpiryDateTime()->getTimestamp() > $expiry->getTimestamp())
            || $issuedActor?->toClaim() !== $actor?->toClaim()
            || $issuedMayAct !== $mayAct
            || ($issuedResources === [] && $resources !== [])
            || array_diff($issuedResources, $resources) !== []
        ) {
            throw $this->misconfigured(
                'The access token does not have the expiry date, actor, `may_act` and resources of this exchange. An'
                . ' override of issueAccessToken() must call prepareAccessToken(), and nothing else may set them'
            );
        }
    }

    /**
     * The client cannot do anything about these, so only the previous exception has the details.
     */
    private function misconfigured(string $message): OAuthServerException
    {
        return OAuthServerException::serverError(
            'The authorization server is not set up for this token exchange',
            new LogicException($message)
        );
    }
}
