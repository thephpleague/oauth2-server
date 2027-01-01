<?php

/**
 * OAuth 2.0 Abstract grant.
 *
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
use DomainException;
use Error;
use Exception;
use League\OAuth2\Server\CryptKeyInterface;
use League\OAuth2\Server\CryptTrait;
use League\OAuth2\Server\Entities\AccessTokenEntityInterface;
use League\OAuth2\Server\Entities\AuthCodeEntityInterface;
use League\OAuth2\Server\Entities\ClientEntityInterface;
use League\OAuth2\Server\Entities\RefreshTokenEntityInterface;
use League\OAuth2\Server\Entities\ResourceRestrictedTokenInterface;
use League\OAuth2\Server\Entities\ScopeEntityInterface;
use League\OAuth2\Server\EventEmitting\EmitterAwarePolyfill;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\Exception\UniqueTokenIdentifierConstraintViolationException;
use League\OAuth2\Server\RedirectUriValidators\RedirectUriValidator;
use League\OAuth2\Server\Repositories\AccessTokenRepositoryInterface;
use League\OAuth2\Server\Repositories\AuthCodeRepositoryInterface;
use League\OAuth2\Server\Repositories\ClientRepositoryInterface;
use League\OAuth2\Server\Repositories\RefreshTokenRepositoryInterface;
use League\OAuth2\Server\Repositories\ScopeRepositoryInterface;
use League\OAuth2\Server\Repositories\UserRepositoryInterface;
use League\OAuth2\Server\RequestAccessTokenResourcesEvent;
use League\OAuth2\Server\RequestEvent;
use League\OAuth2\Server\RequestTypes\AuthorizationRequestInterface;
use League\OAuth2\Server\ResponseTypes\DeviceCodeResponse;
use League\OAuth2\Server\ResponseTypes\GrantedResourcesAwareInterface;
use League\OAuth2\Server\ResponseTypes\ResponseTypeInterface;
use League\Uri\Exceptions\SyntaxError;
use League\Uri\Uri;
use LogicException;
use Psr\Http\Message\ServerRequestInterface;
use RuntimeException;
use TypeError;

use function array_diff;
use function array_filter;
use function array_is_list;
use function array_key_exists;
use function array_values;
use function base64_decode;
use function bin2hex;
use function count;
use function explode;
use function in_array;
use function is_array;
use function is_string;
use function preg_match;
use function random_bytes;
use function str_contains;
use function stripos;
use function strlen;
use function substr;
use function trim;
use function urldecode;

/**
 * Abstract grant class.
 */
abstract class AbstractGrant implements GrantTypeInterface
{
    use EmitterAwarePolyfill;
    use CryptTrait;

    protected const SCOPE_DELIMITER_STRING = ' ';

    protected const MAX_RANDOM_TOKEN_GENERATION_ATTEMPTS = 10;

    /**
     * Repeated parameters are read from the raw request, where the max_input_vars setting of PHP does not apply.
     */
    protected const MAX_RESOURCE_INDICATORS = 50;

    protected const MAX_RESOURCE_INDICATOR_LENGTH = 8000;

    /**
     * The size of the query or body that repeated parameters are read from. Splitting needs many times as much memory.
     */
    protected const MAX_URL_ENCODED_BYTES = 262144;

    protected ClientRepositoryInterface $clientRepository;

    protected AccessTokenRepositoryInterface $accessTokenRepository;

    protected ScopeRepositoryInterface $scopeRepository;

    protected AuthCodeRepositoryInterface $authCodeRepository;

    protected RefreshTokenRepositoryInterface $refreshTokenRepository;

    protected UserRepositoryInterface $userRepository;

    protected DateInterval $refreshTokenTTL;

    protected CryptKeyInterface $privateKey;

    protected string $defaultScope;

    protected bool $revokeRefreshTokens = true;

    /**
     * The RFC 8707 resources of the access token that is being issued.
     *
     * @var list<non-empty-string>
     */
    private array $accessTokenResources = [];

    public function setClientRepository(ClientRepositoryInterface $clientRepository): void
    {
        $this->clientRepository = $clientRepository;
    }

    public function setAccessTokenRepository(AccessTokenRepositoryInterface $accessTokenRepository): void
    {
        $this->accessTokenRepository = $accessTokenRepository;
    }

    public function setScopeRepository(ScopeRepositoryInterface $scopeRepository): void
    {
        $this->scopeRepository = $scopeRepository;
    }

    public function setRefreshTokenRepository(RefreshTokenRepositoryInterface $refreshTokenRepository): void
    {
        $this->refreshTokenRepository = $refreshTokenRepository;
    }

    public function setAuthCodeRepository(AuthCodeRepositoryInterface $authCodeRepository): void
    {
        $this->authCodeRepository = $authCodeRepository;
    }

    public function setUserRepository(UserRepositoryInterface $userRepository): void
    {
        $this->userRepository = $userRepository;
    }

    /**
     * {@inheritdoc}
     */
    public function setRefreshTokenTTL(DateInterval $refreshTokenTTL): void
    {
        $this->refreshTokenTTL = $refreshTokenTTL;
    }

    /**
     * Set the private key
     */
    public function setPrivateKey(CryptKeyInterface $privateKey): void
    {
        $this->privateKey = $privateKey;
    }

    public function setDefaultScope(string $scope): void
    {
        $this->defaultScope = $scope;
    }

    public function revokeRefreshTokens(bool $willRevoke): void
    {
        $this->revokeRefreshTokens = $willRevoke;
    }

    /**
     * Validate the client.
     *
     * @throws OAuthServerException
     */
    protected function validateClient(ServerRequestInterface $request): ClientEntityInterface
    {
        [$clientId, $clientSecret] = $this->getClientCredentials($request);

        $client = $this->getClientEntityOrFail($clientId, $request);

        if ($client->isConfidential()) {
            if ($clientSecret === '') {
                throw OAuthServerException::invalidRequest('client_secret');
            }

            if ($this->clientRepository->validateClient($clientId, $clientSecret, $this->getIdentifier()) === false) {
                $this->getEmitter()->emit(new RequestEvent(RequestEvent::CLIENT_AUTHENTICATION_FAILED, $request));

                throw OAuthServerException::invalidClient($request);
            }
        }

        return $client;
    }

    /**
     * Wrapper around ClientRepository::getClientEntity() that ensures we emit
     * an event and throw an exception if the repo doesn't return a client
     * entity.
     *
     * This is a bit of defensive coding because the interface contract
     * doesn't actually enforce non-null returns/exception-on-no-client so
     * getClientEntity might return null. By contrast, this method will
     * always either return a ClientEntityInterface or throw.
     *
     * @throws OAuthServerException
     */
    protected function getClientEntityOrFail(string $clientId, ServerRequestInterface $request): ClientEntityInterface
    {
        $client = $this->clientRepository->getClientEntity($clientId);

        if ($client instanceof ClientEntityInterface === false) {
            $this->getEmitter()->emit(new RequestEvent(RequestEvent::CLIENT_AUTHENTICATION_FAILED, $request));
            throw OAuthServerException::invalidClient($request);
        }

        if ($this->supportsGrantType($client, $this->getIdentifier()) === false) {
            throw OAuthServerException::unauthorizedClient();
        }

        return $client;
    }

    /**
     * Returns true if the given client is authorized to use the given grant type.
     */
    protected function supportsGrantType(ClientEntityInterface $client, string $grantType): bool
    {
        return method_exists($client, 'supportsGrantType') === false
            || $client->supportsGrantType($grantType) === true;
    }

    /**
     * Gets the client credentials from the request from the request body or
     * the Http Basic Authorization header
     *
     * @return array{0:non-empty-string,1:string}
     *
     * @throws OAuthServerException
     */
    protected function getClientCredentials(ServerRequestInterface $request): array
    {
        [$basicAuthUser, $basicAuthPassword] = $this->getBasicAuthCredentials($request);

        $clientId = $this->getRequestParameter('client_id', $request, $basicAuthUser);

        if ($clientId === null) {
            throw OAuthServerException::invalidRequest('client_id');
        }

        $clientSecret = $this->getRequestParameter('client_secret', $request, $basicAuthPassword);

        return [$clientId, $clientSecret ?? ''];
    }

    /**
     * Validate redirectUri from the request. If a redirect URI is provided
     * ensure it matches what is pre-registered
     *
     * @throws OAuthServerException
     */
    protected function validateRedirectUri(
        string $redirectUri,
        ClientEntityInterface $client,
        ServerRequestInterface $request
    ): void {
        $validator = new RedirectUriValidator($client->getRedirectUri());

        if (!$validator->validateRedirectUri($redirectUri)) {
            $this->getEmitter()->emit(new RequestEvent(RequestEvent::CLIENT_AUTHENTICATION_FAILED, $request));
            throw OAuthServerException::invalidClient($request);
        }
    }

    /**
     * Validate scopes in the request.
     *
     * @param null|string|string[] $scopes
     *
     * @throws OAuthServerException
     *
     * @return ScopeEntityInterface[]
     */
    public function validateScopes(string|array|null $scopes, ?string $redirectUri = null): array
    {
        if ($scopes === null) {
            $scopes = [];
        } elseif (is_string($scopes)) {
            $scopes = $this->convertScopesQueryStringToArray($scopes);
        }

        $validScopes = [];

        foreach ($scopes as $scopeItem) {
            $scope = $this->scopeRepository->getScopeEntityByIdentifier($scopeItem);

            if ($scope instanceof ScopeEntityInterface === false) {
                throw OAuthServerException::invalidScope($scopeItem, $redirectUri);
            }

            $validScopes[] = $scope;
        }

        return $validScopes;
    }

    /**
     * Converts a scopes query string to an array to easily iterate for validation.
     *
     * @return string[]
     */
    private function convertScopesQueryStringToArray(string $scopes): array
    {
        return array_filter(explode(self::SCOPE_DELIMITER_STRING, trim($scopes)), static fn ($scope) => $scope !== '');
    }

    /**
     * The RFC 8707 resources requested with a token request (section 2.2).
     *
     * @throws OAuthServerException
     *
     * @return list<non-empty-string>
     */
    protected function getRequestedResources(ServerRequestInterface $request): array
    {
        return $this->parseResourceIndicators($this->getRawRequestParameter('resource', $request));
    }

    /**
     * Narrow the resources of an existing grant (authorization code or refresh
     * token) to the ones requested with the token request, RFC 8707 section 2.2.
     *
     * Omitting `resource` means the full granted set. A resource outside that
     * set is rejected, and so is any resource when the grant has none: the
     * resource owner never approved it. Values are compared as exact strings
     * (RFC 3986 section 6.2.1), without any normalization.
     *
     * @param list<non-empty-string> $granted
     * @param list<non-empty-string> $requested
     *
     * @throws OAuthServerException
     *
     * @return list<non-empty-string>
     */
    protected function narrowResources(array $granted, array $requested): array
    {
        if (array_diff($requested, $granted) !== []) {
            throw OAuthServerException::invalidTarget('Requested resource exceeds the originally granted resources');
        }

        return $requested === [] ? $granted : $requested;
    }

    /**
     * Let the application apply its policy to the resources, through
     * {@see RequestAccessTokenResourcesEvent}.
     *
     * Must be called before anything is issued or revoked, so that a denied
     * request has no side effects.
     *
     * @param ScopeEntityInterface[] $scopes
     * @param list<non-empty-string> $resources
     *
     * @throws OAuthServerException
     *
     * @return list<non-empty-string>
     */
    protected function resolveResources(
        ServerRequestInterface $request,
        ClientEntityInterface $client,
        ?string $userIdentifier,
        array $scopes,
        array $resources,
        string $eventName = RequestEvent::ACCESS_TOKEN_RESOURCES_RESOLVING,
        ?string $redirectUri = null
    ): array {
        $event = new RequestAccessTokenResourcesEvent($eventName, $request, $client, $userIdentifier, $scopes, $resources);
        $this->getEmitter()->emit($event);

        if ($event->isRequestDenied()) {
            throw OAuthServerException::invalidTarget($event->getDenyReason(), $redirectUri);
        }

        $resolved = $this->normalizeResources($event->getResources())
            ?? throw new LogicException('The resources set by an event listener must be non-empty strings');

        // An empty list means "unrestricted". A listener that filtered out every resource did not mean that.
        if ($resolved === [] && $resources !== [] && !$event->isRestrictionRemoved()) {
            throw OAuthServerException::invalidTarget('None of the requested resources is allowed', $redirectUri);
        }

        // Find out now, before the user is asked for consent and before a code or refresh token is used up
        if ($resolved !== []) {
            $this->requireResourceSupport($this->accessTokenRepository->getNewToken($client, $scopes, $userIdentifier));
        }

        return $resolved;
    }

    /**
     * Check a list of resources that did not come straight from the request,
     * e.g. from the payload of an authorization code or refresh token.
     *
     * @return list<non-empty-string>|null Null if malformed. Callers must fail then: dropping the
     *                                     malformed entries would widen the grant.
     */
    protected function normalizeResources(mixed $resources): ?array
    {
        if (!is_array($resources) || !array_is_list($resources)) {
            return null;
        }

        $normalized = [];

        foreach ($resources as $resource) {
            if (!is_string($resource) || $resource === '') {
                return null;
            }

            $normalized[] = $resource;
        }

        return $normalized;
    }

    /**
     * Hand the full set of granted resources to the response type, which
     * stores it in the refresh token. This is not the set of the access token:
     * narrowing that one leaves the underlying grant as it was.
     *
     * @param list<non-empty-string> $resources
     *
     * @throws LogicException When the response type cannot store the resources, because the refresh
     *                        token would then silently lose the restriction.
     */
    protected function setGrantedResources(ResponseTypeInterface $responseType, array $resources): void
    {
        if ($responseType instanceof GrantedResourcesAwareInterface) {
            $responseType->setGrantedResources($resources);

            return;
        }

        if ($resources !== []) {
            throw new LogicException(
                'The response type must implement '
                . GrantedResourcesAwareInterface::class
                . ' to support RFC 8707 resource indicators.'
            );
        }
    }

    /**
     * Issue an access token that is bound to the given RFC 8707 resources.
     * Without resources this is {@see issueAccessToken()}.
     *
     * An override of issueAccessToken() must call the parent, or set the
     * resources itself. Otherwise this throws an exception, but only after the
     * override stored its token and, on refresh, the old tokens were revoked.
     *
     * @param ScopeEntityInterface[] $scopes
     * @param list<non-empty-string> $resources
     *
     * @throws OAuthServerException
     * @throws UniqueTokenIdentifierConstraintViolationException
     * @throws LogicException When the access token entity cannot carry the resources, which is checked before
     *                        the token is persisted, or when an override of issueAccessToken() dropped them
     */
    protected function issueResourceRestrictedAccessToken(
        DateInterval $accessTokenTTL,
        ClientEntityInterface $client,
        string|null $userIdentifier,
        array $scopes,
        array $resources
    ): AccessTokenEntityInterface {
        // An override of issueAccessToken() has to be called for these tokens too
        $this->accessTokenResources = $resources;

        try {
            $accessToken = $this->issueAccessToken($accessTokenTTL, $client, $userIdentifier, $scopes);
        } finally {
            $this->accessTokenResources = [];
        }

        if ($resources !== []) {
            $issued = $accessToken instanceof ResourceRestrictedTokenInterface ? $accessToken->getResources() : [];

            if ($issued === [] || array_diff($issued, $resources) !== []) {
                throw new LogicException('An override of issueAccessToken() must keep the resources of the access token');
            }
        }

        return $accessToken;
    }

    /**
     * @throws LogicException When the access token entity cannot carry RFC 8707 resources
     */
    private function requireResourceSupport(AccessTokenEntityInterface $accessToken): ResourceRestrictedTokenInterface
    {
        return $accessToken instanceof ResourceRestrictedTokenInterface ? $accessToken : throw new LogicException(
            'The access token entity must implement '
            . ResourceRestrictedTokenInterface::class
            . ' to support RFC 8707 resource indicators.'
        );
    }

    /**
     * Parse and validate the values of the repeatable RFC 8707 `resource`
     * parameter.
     *
     * @param string|array<array-key, mixed>|null $raw Value as returned by {@see getRawRequestParameter()}
     *                                                 or {@see getRawQueryStringParameter()}.
     *
     * @throws OAuthServerException When any entry is not a valid resource indicator.
     *
     * @return list<non-empty-string> The unique resource indicators (empty if none provided).
     */
    protected function parseResourceIndicators(string|array|null $raw, ?string $redirectUri = null): array
    {
        if ($raw === null || $raw === '') {
            return [];
        }

        if (is_array($raw) && count($raw) > static::MAX_RESOURCE_INDICATORS) {
            throw OAuthServerException::invalidTarget('Too many resource indicators', $redirectUri);
        }

        $resources = [];

        foreach ((array) $raw as $value) {
            $resource = $this->validateResourceIndicator($value, $redirectUri);

            if (!in_array($resource, $resources, true)) {
                $resources[] = $resource;
            }
        }

        return $resources;
    }

    /**
     * Validate a single `resource` value: an absolute URI without a fragment
     * component (RFC 8707 section 2). The value is never normalized, because
     * resources are compared as exact strings later on.
     *
     * @throws OAuthServerException
     *
     * @return non-empty-string
     */
    private function validateResourceIndicator(mixed $value, ?string $redirectUri): string
    {
        if (!is_string($value)) {
            throw OAuthServerException::invalidTarget('Resource indicator must be a string', $redirectUri);
        }

        if ($value === '') {
            throw OAuthServerException::invalidTarget('Resource indicator must not be empty', $redirectUri);
        }

        // "https://example.com/#" has a fragment component too, an empty one (RFC 3986 section 3.5)
        if (str_contains($value, '#')) {
            throw OAuthServerException::invalidTarget(
                'Resource indicator must not contain a fragment component',
                $redirectUri
            );
        }

        if (strlen($value) > static::MAX_RESOURCE_INDICATOR_LENGTH) {
            throw OAuthServerException::invalidTarget('Resource indicator is too long', $redirectUri);
        }

        if (preg_match('/^[a-z][a-z0-9+.-]*:/i', $value) !== 1) {
            throw OAuthServerException::invalidTarget('Resource indicator must be an absolute URI', $redirectUri);
        }

        // League\Uri percent-encodes characters that are not allowed in a URI instead of rejecting them. Brackets are
        // only allowed around an IP address in the authority, which League\Uri checks.
        if (
            preg_match(
                '/^[a-z0-9+.-]++:(?:\/\/(?:[a-z0-9\-._~:\[\]@!$&\'()*+,;=]|%[0-9a-f]{2})*+)?+'
                . '(?:[a-z0-9\-._~:\/?@!$&\'()*+,;=]|%[0-9a-f]{2})*+$/iD',
                $value
            ) !== 1
        ) {
            throw OAuthServerException::invalidTarget('Resource indicator must be a valid URI', $redirectUri);
        }

        try {
            $uri = Uri::new($value);
        } catch (SyntaxError) {
            throw OAuthServerException::invalidTarget('Resource indicator must be a valid URI', $redirectUri);
        }

        // Not an RFC 8707 rule: credentials in the URI would end up in tokens and logs
        if ($uri->getUserInfo() !== null) {
            throw OAuthServerException::invalidTarget(
                'Resource indicator must not contain a userinfo component',
                $redirectUri
            );
        }

        return $value;
    }

    /**
     * Parse request parameter.
     *
     * @param array<array-key, mixed> $request
     *
     * @return non-empty-string|null
     *
     * @throws OAuthServerException
     */
    private static function parseParam(string $parameter, array $request, ?string $default = null): ?string
    {
        $value = $request[$parameter] ?? '';

        if (is_scalar($value)) {
            $value = trim((string) $value);
        } else {
            throw OAuthServerException::invalidRequest($parameter);
        }

        if ($value === '') {
            $value = $default === null ? null : trim($default);

            if ($value === '') {
                $value = null;
            }
        }

        return $value;
    }

    /**
     * Retrieve request parameter.
     *
     * @return non-empty-string|null
     *
     * @throws OAuthServerException
     */
    protected function getRequestParameter(string $parameter, ServerRequestInterface $request, ?string $default = null): ?string
    {
        return self::parseParam($parameter, (array) $request->getParsedBody(), $default);
    }

    /**
     * Retrieve a request parameter that may be repeated, such as the RFC 8707
     * `resource` parameter, without coercing it to a string.
     *
     * PHP keeps only the last value of `name=a&name=b`. If the raw body is
     * still readable all values are returned, otherwise only the last one.
     *
     * @throws OAuthServerException When the value is neither null, string, nor array, or the body is too large.
     *
     * @return string|array<array-key, mixed>|null
     */
    protected function getRawRequestParameter(string $parameter, ServerRequestInterface $request): string|array|null
    {
        $value = $this->extractRawParameterValue((array) $request->getParsedBody(), $parameter);

        return is_string($value)
            ? $this->restoreRepeatedValues($parameter, $value, $this->getUrlEncodedBody($request))
            : $value;
    }

    /**
     * Retrieve a query string parameter that may be repeated. See
     * {@see getRawRequestParameter()}; the raw query is taken from the URI.
     *
     * @throws OAuthServerException When the value is neither null, string, nor array, or the query is too large.
     *
     * @return string|array<array-key, mixed>|null
     */
    protected function getRawQueryStringParameter(string $parameter, ServerRequestInterface $request): string|array|null
    {
        $value = $this->extractRawParameterValue($request->getQueryParams(), $parameter);

        return is_string($value)
            ? $this->restoreRepeatedValues($parameter, $value, $request->getUri()->getQuery())
            : $value;
    }

    /**
     * @param array<array-key, mixed> $source
     *
     * @throws OAuthServerException When the value is neither null, string, nor array.
     *
     * @return string|array<array-key, mixed>|null
     */
    private function extractRawParameterValue(array $source, string $parameter): string|array|null
    {
        $value = $source[$parameter] ?? null;

        if ($value === null || is_string($value) || is_array($value)) {
            return $value;
        }

        throw OAuthServerException::invalidRequest($parameter);
    }

    /**
     * Find the values of `name=a&name=b` that PHP dropped.
     *
     * The raw string is only trusted when its last value is the parsed one.
     * Otherwise the parsed parameters were replaced, e.g. by a middleware, and
     * take precedence.
     *
     * @throws OAuthServerException If the raw string is too large. Without it the client would not get what it asked for
     *
     * @return string|list<string>
     */
    private function restoreRepeatedValues(string $parameter, string $parsedValue, string $encoded): string|array
    {
        if (strlen($encoded) > static::MAX_URL_ENCODED_BYTES) {
            throw new OAuthServerException('The request is too large.', 3, 'invalid_request', 413);
        }

        $values = [];

        foreach (explode('&', $encoded) as $pair) {
            [$name, $value] = explode('=', $pair, 2) + [1 => ''];

            if (urldecode($name) === $parameter) {
                $values[] = urldecode($value);
            }
        }

        if (count($values) < 2 || $values[count($values) - 1] !== $parsedValue) {
            return $parsedValue;
        }

        // Parameters without a value are treated as omitted (RFC 6749 section 3.2)
        return array_values(array_filter($values, static fn (string $value): bool => $value !== ''));
    }

    /**
     * Read the raw body, up to just over the allowed size. Empty if it is not available.
     */
    private function getUrlEncodedBody(ServerRequestInterface $request): string
    {
        $body = $request->getBody();

        if (
            stripos($request->getHeaderLine('Content-Type'), 'application/x-www-form-urlencoded') !== 0
            || !$body->isReadable()
            || !$body->isSeekable()
        ) {
            return '';
        }

        try {
            $position = $body->tell();
            $body->rewind();
            $contents = '';

            while (strlen($contents) <= static::MAX_URL_ENCODED_BYTES && ($chunk = $body->read(8192)) !== '') {
                $contents .= $chunk;
            }

            $body->seek($position);
        } catch (RuntimeException) {
            return '';
        }

        return $contents;
    }

    /**
     * Retrieve HTTP Basic Auth credentials with the Authorization header
     * of a request. First index of the returned array is the username,
     * second is the password (so list() will work). If the header does
     * not exist, or is otherwise an invalid HTTP Basic header, return
     * [null, null].
     *
     * @return array{0:non-empty-string,1:string}|array{0:null,1:null}
     */
    protected function getBasicAuthCredentials(ServerRequestInterface $request): array
    {
        if (!$request->hasHeader('Authorization')) {
            return [null, null];
        }

        $header = $request->getHeader('Authorization')[0];
        if (stripos($header, 'Basic ') !== 0) {
            return [null, null];
        }

        $decoded = base64_decode(substr($header, 6), true);

        if ($decoded === false) {
            return [null, null];
        }

        if (str_contains($decoded, ':') === false) {
            return [null, null]; // HTTP Basic header without colon isn't valid
        }

        [$username, $password] = explode(':', $decoded, 2);

        if ($username === '') {
            return [null, null];
        }

        return [$username, $password];
    }

    /**
     * Retrieve query string parameter.
     *
     * @return non-empty-string|null
     *
     * @throws OAuthServerException
     */
    protected function getQueryStringParameter(string $parameter, ServerRequestInterface $request, ?string $default = null): ?string
    {
        return self::parseParam($parameter, $request->getQueryParams(), $default);
    }

    /**
     * Retrieve cookie parameter.
     *
     * @return non-empty-string|null
     *
     * @throws OAuthServerException
     */
    protected function getCookieParameter(string $parameter, ServerRequestInterface $request, ?string $default = null): ?string
    {
        return self::parseParam($parameter, $request->getCookieParams(), $default);
    }

    /**
     * Retrieve server parameter.
     *
     * @return non-empty-string|null
     *
     * @throws OAuthServerException
     */
    protected function getServerParameter(string $parameter, ServerRequestInterface $request, ?string $default = null): ?string
    {
        return self::parseParam($parameter, $request->getServerParams(), $default);
    }

    /**
     * Issue an access token.
     *
     * @param ScopeEntityInterface[] $scopes
     *
     * @throws OAuthServerException
     * @throws UniqueTokenIdentifierConstraintViolationException
     */
    protected function issueAccessToken(
        DateInterval $accessTokenTTL,
        ClientEntityInterface $client,
        string|null $userIdentifier,
        array $scopes = []
    ): AccessTokenEntityInterface {
        $maxGenerationAttempts = self::MAX_RANDOM_TOKEN_GENERATION_ATTEMPTS;

        // Read this before the repository is called, which may let another request run if the grant is shared
        $resources = $this->accessTokenResources;

        $accessToken = $this->accessTokenRepository->getNewToken($client, $scopes, $userIdentifier);
        $accessToken->setExpiryDateTime((new DateTimeImmutable())->add($accessTokenTTL));
        $accessToken->setPrivateKey($this->privateKey);

        if ($resources !== []) {
            $this->requireResourceSupport($accessToken)->setResources($resources);
        }

        while ($maxGenerationAttempts-- > 0) {
            $accessToken->setIdentifier($this->generateUniqueIdentifier());
            try {
                $this->accessTokenRepository->persistNewAccessToken($accessToken);

                return $accessToken;
            } catch (UniqueTokenIdentifierConstraintViolationException $e) {
                if ($maxGenerationAttempts === 0) {
                    throw $e;
                }
            }
        }

        // This should never be hit. It is here to work around a PHPStan false error
        return $accessToken;
    }

    /**
     * Issue an auth code.
     *
     * @param non-empty-string       $userIdentifier
     * @param ScopeEntityInterface[] $scopes
     *
     * @throws OAuthServerException
     * @throws UniqueTokenIdentifierConstraintViolationException
     */
    protected function issueAuthCode(
        DateInterval $authCodeTTL,
        ClientEntityInterface $client,
        string $userIdentifier,
        ?string $redirectUri,
        array $scopes = []
    ): AuthCodeEntityInterface {
        $maxGenerationAttempts = self::MAX_RANDOM_TOKEN_GENERATION_ATTEMPTS;

        $authCode = $this->authCodeRepository->getNewAuthCode();
        $authCode->setExpiryDateTime((new DateTimeImmutable())->add($authCodeTTL));
        $authCode->setClient($client);
        $authCode->setUserIdentifier($userIdentifier);

        if ($redirectUri !== null) {
            $authCode->setRedirectUri($redirectUri);
        }

        foreach ($scopes as $scope) {
            $authCode->addScope($scope);
        }

        while ($maxGenerationAttempts-- > 0) {
            $authCode->setIdentifier($this->generateUniqueIdentifier());
            try {
                $this->authCodeRepository->persistNewAuthCode($authCode);

                return $authCode;
            } catch (UniqueTokenIdentifierConstraintViolationException $e) {
                if ($maxGenerationAttempts === 0) {
                    throw $e;
                }
            }
        }

        // This should never be hit. It is here to work around a PHPStan false error
        return $authCode;
    }

    /**
     * @throws OAuthServerException
     * @throws UniqueTokenIdentifierConstraintViolationException
     */
    protected function issueRefreshToken(AccessTokenEntityInterface $accessToken): ?RefreshTokenEntityInterface
    {
        if ($this->supportsGrantType($accessToken->getClient(), 'refresh_token') === false) {
            return null;
        }

        $refreshToken = $this->refreshTokenRepository->getNewRefreshToken();

        if ($refreshToken === null) {
            return null;
        }

        $refreshToken->setExpiryDateTime((new DateTimeImmutable())->add($this->refreshTokenTTL));
        $refreshToken->setAccessToken($accessToken);

        $maxGenerationAttempts = self::MAX_RANDOM_TOKEN_GENERATION_ATTEMPTS;

        while ($maxGenerationAttempts-- > 0) {
            $refreshToken->setIdentifier($this->generateUniqueIdentifier());
            try {
                $this->refreshTokenRepository->persistNewRefreshToken($refreshToken);

                return $refreshToken;
            } catch (UniqueTokenIdentifierConstraintViolationException $e) {
                if ($maxGenerationAttempts === 0) {
                    throw $e;
                }
            }
        }

        // This should never be hit. It is here to work around a PHPStan false error
        return $refreshToken;
    }

    /**
     * Generate a new unique identifier.
     *
     * @return non-empty-string
     *
     * @throws OAuthServerException
     */
    protected function generateUniqueIdentifier(int $length = 40): string
    {
        try {
            if ($length < 1) {
                throw new DomainException('Length must be a positive integer');
            }

            return bin2hex(random_bytes($length));
            // @codeCoverageIgnoreStart
        } catch (TypeError | Error $e) {
            throw OAuthServerException::serverError('An unexpected error has occurred', $e);
        } catch (Exception $e) {
            // If you get this message, the CSPRNG failed hard.
            throw OAuthServerException::serverError('Could not generate a random string', $e);
        }
        // @codeCoverageIgnoreEnd
    }

    /**
     * {@inheritdoc}
     */
    public function canRespondToAccessTokenRequest(ServerRequestInterface $request): bool
    {
        $requestParameters = (array) $request->getParsedBody();

        return (
            array_key_exists('grant_type', $requestParameters)
            && $requestParameters['grant_type'] === $this->getIdentifier()
        );
    }

    /**
     * {@inheritdoc}
     */
    public function canRespondToAuthorizationRequest(ServerRequestInterface $request): bool
    {
        return false;
    }

    /**
     * {@inheritdoc}
     */
    public function validateAuthorizationRequest(ServerRequestInterface $request): AuthorizationRequestInterface
    {
        throw new LogicException('This grant cannot validate an authorization request');
    }

    /**
     * {@inheritdoc}
     */
    public function completeAuthorizationRequest(AuthorizationRequestInterface $authorizationRequest): ResponseTypeInterface
    {
        throw new LogicException('This grant cannot complete an authorization request');
    }

    /**
     * {@inheritdoc}
     */
    public function canRespondToDeviceAuthorizationRequest(ServerRequestInterface $request): bool
    {
        return false;
    }

    /**
     * {@inheritdoc}
     */
    public function respondToDeviceAuthorizationRequest(ServerRequestInterface $request): DeviceCodeResponse
    {
        throw new LogicException('This grant cannot validate a device authorization request');
    }

    /**
     * {@inheritdoc}
     */
    public function completeDeviceAuthorizationRequest(string $deviceCode, string $userId, bool $userApproved): void
    {
        throw new LogicException('This grant cannot complete a device authorization request');
    }

    /**
     * {@inheritdoc}
     */
    public function setIntervalVisibility(bool $intervalVisibility): void
    {
        throw new LogicException('This grant does not support the interval parameter');
    }

    /**
     * {@inheritdoc}
     */
    public function getIntervalVisibility(): bool
    {
        return false;
    }

    /**
     * {@inheritdoc}
     */
    public function setIncludeVerificationUriComplete(bool $includeVerificationUriComplete): void
    {
        throw new LogicException('This grant does not support the verification_uri_complete parameter');
    }
}
