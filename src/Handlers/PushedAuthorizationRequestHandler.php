<?php

/**
 * @author      Alex Bilbie <hello@alexbilbie.com>
 * @copyright   Copyright (c) Alex Bilbie
 * @license     http://mit-license.org/
 *
 * @link        https://github.com/thephpleague/oauth2-server
 */

declare(strict_types=1);

namespace League\OAuth2\Server\Handlers;

use DateInterval;
use DateTimeImmutable;
use InvalidArgumentException;
use League\OAuth2\Server\Entities\ClientEntityInterface;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\Grant\GrantTypeInterface;
use League\OAuth2\Server\Grant\PushedAuthorizationRequestGrantInterface;
use League\OAuth2\Server\Repositories\PushedAuthorizationRequestRepositoryInterface;
use League\OAuth2\Server\RequestTypes\AuthorizationRequestInterface;
use League\OAuth2\Server\RequestTypes\PushedAuthorizationRequestAwareInterface;
use LogicException;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use RuntimeException;

use function array_filter;
use function array_key_first;
use function bin2hex;
use function explode;
use function http_build_query;
use function implode;
use function in_array;
use function is_array;
use function is_int;
use function is_string;
use function json_decode;
use function json_encode;
use function parse_str;
use function preg_match;
use function random_bytes;
use function stripos;
use function strlen;
use function substr_count;
use function time;
use function trim;
use function urldecode;
use function urlencode;

/**
 * Accepts, restores and uses up pushed authorization requests (RFC 9126).
 *
 * @internal Use the methods of AuthorizationServer
 */
final class PushedAuthorizationRequestHandler
{
    private const REQUEST_URI_PREFIX = 'urn:ietf:params:oauth:request_uri:';

    /**
     * The attribute of a restored request that holds its request URI. Clients cannot set request attributes.
     */
    private const REQUEST_URI_ATTRIBUTE = self::class;

    /**
     * Parameters for client authentication are not part of the authorization request (RFC 9126 section 2.1).
     */
    private const CLIENT_AUTHENTICATION_PARAMETERS = ['client_secret', 'client_assertion', 'client_assertion_type'];

    /**
     * The payload, which is slightly larger than the parameters, has to fit in 64 KiB.
     */
    private const MAX_BYTES = 32768;

    private const MAX_PARAMETERS = 200;

    /**
     * The only parameter that a specification allows more than once in an authorization request (RFC 8707 section 2).
     */
    private const REPEATABLE_PARAMETER = 'resource';

    /**
     * How many seconds a user may take to log in and decide, after the request URI has expired.
     */
    private const COMPLETION_PERIOD = 3600;

    /**
     * @throws InvalidArgumentException If the lifetime is shorter than a second
     */
    public function __construct(
        private PushedAuthorizationRequestRepositoryInterface $repository,
        private DateInterval $requestUriTTL
    ) {
        $now = self::now();

        if ($now->add($requestUriTTL)->getTimestamp() <= $now->getTimestamp()) {
            throw new InvalidArgumentException('The lifetime of request URIs must be at least one second');
        }
    }

    /**
     * Respond to a request to the pushed authorization request endpoint (RFC 9126 section 2).
     *
     * @param GrantTypeInterface[] $grantTypes
     *
     * @throws OAuthServerException Never with a redirect, because the client itself is waiting for the answer
     */
    public function respondToRequest(
        ServerRequestInterface $request,
        ResponseInterface $response,
        array $grantTypes
    ): ResponseInterface {
        if ($request->getMethod() !== 'POST') {
            throw new class ('The request method must be POST.', 3, 'invalid_request', 405) extends OAuthServerException {
                /**
                 * @return array<string, string>
                 */
                public function getHttpHeaders(): array
                {
                    // Required with this status code (RFC 9110 section 15.5.6)
                    return parent::getHttpHeaders() + ['Allow' => 'POST'];
                }
            };
        }

        $query = $this->encodeAuthorizationParameters($request);
        $authorizationHttpRequest = self::withQuery($request, $query);
        $parameters = $authorizationHttpRequest->getQueryParams();

        [$grantType, $client] = $this->authenticateClient($request, $authorizationHttpRequest, $grantTypes);

        if (isset($parameters['request_uri'])) {
            throw OAuthServerException::invalidRequest('request_uri', 'The `request_uri` parameter cannot be pushed');
        }

        // Ignoring a request object would drop the parameters in it
        if (isset($parameters['request'])) {
            throw OAuthServerException::invalidRequest('request', 'Request objects are not supported');
        }

        // Whatever the client authenticated with, the request has to be its own. Only valid UTF-8 can be stored as JSON.
        $clientId = $parameters['client_id'] ?? null;

        if (
            !is_string($clientId)
            || trim($clientId) !== $client->getIdentifier()
            || preg_match('//u', $clientId) !== 1
        ) {
            throw OAuthServerException::invalidRequest('client_id');
        }

        if (!isset($parameters['response_type'])) {
            throw OAuthServerException::invalidRequest('response_type');
        }

        if ($grantType === null) {
            throw OAuthServerException::unsupportedResponseType();
        }

        try {
            $authorizationRequest = $grantType->validateAuthorizationRequest($authorizationHttpRequest);
        } catch (OAuthServerException $exception) {
            throw $this->toDirectError($exception, $request);
        }

        // Find out now rather than when the user arrives
        self::requireRequestUriSupport($authorizationRequest);

        $now = self::now();
        $expiresAt = $now->add($this->requestUriTTL);
        $reference = bin2hex(random_bytes(32));

        $this->repository->persistPushedAuthorizationRequest(
            $reference,
            json_encode([
                'client_id'  => $client->getIdentifier(),
                'expires_at' => $expiresAt->getTimestamp(),
                'query'      => $query,
            ], JSON_THROW_ON_ERROR),
            $expiresAt->setTimestamp($expiresAt->getTimestamp() + self::COMPLETION_PERIOD)
        );

        $response = $response
            ->withStatus(201)
            ->withHeader('cache-control', 'no-cache, no-store')
            ->withHeader('content-type', 'application/json');

        $response->getBody()->write(json_encode([
            'request_uri' => self::REQUEST_URI_PREFIX . $reference,
            'expires_in'  => $expiresAt->getTimestamp() - $now->getTimestamp(),
        ], JSON_THROW_ON_ERROR));

        return $response;
    }

    /**
     * Replace the query of an authorization request that has a `request_uri` with the pushed parameters.
     *
     * Nothing of the original query is kept, so it can neither override nor add to what was pushed. The request URI is
     * not used up: users reload the page, and browsers and link scanners may load it in advance.
     *
     * @throws OAuthServerException
     */
    public function restoreRequest(ServerRequestInterface $request): ServerRequestInterface
    {
        $query = $request->getQueryParams();
        $requestUri = $query['request_uri'] ?? '';

        // A parameter without a value is treated as omitted (RFC 6749 section 3.1)
        if ($requestUri === '') {
            return $request;
        }

        $clientId = $query['client_id'] ?? '';

        if (!is_string($clientId) || $clientId === '') {
            throw OAuthServerException::invalidRequest('client_id');
        }

        if (($query['request'] ?? '') !== '') {
            throw OAuthServerException::invalidRequest(
                'request',
                'The `request` and `request_uri` parameters cannot be used together'
            );
        }

        // Other request URIs, such as the https URLs of RFC 9101, are refused and never fetched
        $payload = $this->getPayload(is_string($requestUri) ? self::getReference($requestUri) : null);

        if ($payload['client_id'] !== $clientId || $payload['expires_at'] <= time()) {
            throw self::unusableRequestUri();
        }

        return self::withQuery($request, $payload['query'])->withAttribute(self::REQUEST_URI_ATTRIBUTE, $requestUri);
    }

    /**
     * Get the request URI a request was restored from, or null if it was not pushed.
     */
    public static function getRequestUri(ServerRequestInterface $request): ?string
    {
        $requestUri = $request->getAttribute(self::REQUEST_URI_ATTRIBUTE);

        return is_string($requestUri) ? $requestUri : null;
    }

    /**
     * Use up the request URI.
     *
     * @throws OAuthServerException If it was used before, or if the user took too long
     */
    public function claimRequestUri(string $requestUri): void
    {
        $reference = self::getReference($requestUri);

        // The application may delete expired requests late or not at all
        if (
            $reference === null
            || $this->getPayload($reference)['expires_at'] + self::COMPLETION_PERIOD <= time()
            || !$this->repository->claimPushedAuthorizationRequest($reference)
        ) {
            throw self::unusableRequestUri();
        }
    }

    /**
     * @return array{client_id: string, expires_at: int, query: string}
     *
     * @throws OAuthServerException
     */
    private function getPayload(?string $reference): array
    {
        $payload = $reference === null ? null : $this->repository->getPushedAuthorizationRequest($reference);

        if ($payload === null) {
            throw self::unusableRequestUri();
        }

        $payload = json_decode($payload, true);

        if (
            !is_array($payload)
            || !is_string($payload['client_id'] ?? null)
            || !is_int($payload['expires_at'] ?? null)
            || !is_string($payload['query'] ?? null)
        ) {
            throw OAuthServerException::serverError('The stored pushed authorization request is malformed');
        }

        return $payload;
    }

    /**
     * @throws LogicException If the request URI would get lost before it can be used up
     */
    public static function requireRequestUriSupport(
        AuthorizationRequestInterface $authorizationRequest
    ): PushedAuthorizationRequestAwareInterface {
        return $authorizationRequest instanceof PushedAuthorizationRequestAwareInterface
            ? $authorizationRequest
            : throw new LogicException(
                'The authorization request implementation must implement '
                . PushedAuthorizationRequestAwareInterface::class
                . ' to support pushed authorization requests.'
            );
    }

    /**
     * Authenticate the client with the grant that handles the request. If there is none, another one that the client may
     * use does it, so that clients are always authenticated first (RFC 9126 section 2.1).
     *
     * @param GrantTypeInterface[] $grantTypes
     *
     * @return array{0: GrantTypeInterface|null, 1: ClientEntityInterface} Null if no grant handles the request
     *
     * @throws OAuthServerException
     * @throws LogicException       If no grant is enabled that uses the authorization endpoint
     */
    private function authenticateClient(
        ServerRequestInterface $request,
        ServerRequestInterface $authorizationHttpRequest,
        array $grantTypes
    ): array {
        $query = $authorizationHttpRequest->getQueryParams();
        $grantTypes = array_filter(
            $grantTypes,
            static fn (GrantTypeInterface $grantType): bool => $grantType instanceof PushedAuthorizationRequestGrantInterface
        );

        if (isset($query['response_type'], $query['client_id']) && is_string($query['response_type'])) {
            foreach ($grantTypes as $grantType) {
                if ($grantType->canRespondToAuthorizationRequest($authorizationHttpRequest)) {
                    return [$grantType, $grantType->authenticatePushedAuthorizationRequestClient($request)];
                }
            }
        }

        $unauthorized = null;

        foreach ($grantTypes as $grantType) {
            try {
                return [null, $grantType->authenticatePushedAuthorizationRequestClient($request)];
            } catch (OAuthServerException $exception) {
                // It says nothing about the request if the client may not use this grant
                if ($exception->getErrorType() !== 'unauthorized_client') {
                    throw $exception;
                }

                $unauthorized ??= $exception;
            }
        }

        throw $unauthorized
            ?? new LogicException('Pushed authorization requests need a grant that uses the authorization endpoint');
    }

    /**
     * Turn an error of the authorization endpoint into one that can be returned to the client directly.
     */
    private function toDirectError(OAuthServerException $exception, ServerRequestInterface $request): OAuthServerException
    {
        // The client has been authenticated by now. The grants also use this error for a redirect URI that is missing
        // or not registered, for which RFC 9126 section 2.3 suggests invalid_request.
        if ($exception->getErrorType() === 'invalid_client') {
            return OAuthServerException::invalidRequest('redirect_uri', null, $exception);
        }

        if (!$exception->hasRedirect()) {
            return $exception;
        }

        $directError = new OAuthServerException(
            $exception->getMessage(),
            $exception->getCode(),
            $exception->getErrorType(),
            $exception->getHttpStatusCode(),
            $exception->getHint(),
            null,
            $exception
        );
        $directError->setPayload($exception->getPayload());
        $directError->setServerRequest($request);

        return $directError;
    }

    /**
     * Encode the authorization request parameters in the body as a query string, without those for client authentication.
     *
     * PHP keeps only the last value of `name=a&name=b`, so the parameters are taken from the raw body where possible. The
     * parsed body takes precedence if it differs, as it may have been changed on purpose, e.g. by a middleware.
     *
     * Repeated parameters are refused (RFC 6749 section 3.1). Otherwise only the last value would be validated, while
     * others that read the restored request could use the first one.
     *
     * @throws OAuthServerException
     */
    private function encodeAuthorizationParameters(ServerRequestInterface $request): string
    {
        $rawBody = $this->readUrlEncodedBody($request);
        $this->assertSize($rawBody);

        $rawPairs = [];

        foreach (explode('&', $rawBody) as $pair) {
            [$name, $value] = explode('=', $pair, 2) + [1 => ''];
            $pair = urlencode(urldecode($name)) . '=' . urlencode(urldecode($value));

            // PHP changes some names, e.g. "a.b" to "a_b" and "a[]" to "a"
            parse_str($pair, $parsed);
            $parsedName = array_key_first($parsed);

            if ($parsedName === null) {
                continue;
            }

            if (isset($rawPairs[$parsedName]) && $parsedName !== self::REPEATABLE_PARAMETER) {
                throw OAuthServerException::invalidRequest(
                    (string) $parsedName,
                    'The `' . urlencode((string) $parsedName) . '` parameter must not be repeated'
                );
            }

            $rawPairs[$parsedName][] = $pair;
        }

        $encoded = [];

        foreach ((array) $request->getParsedBody() as $name => $value) {
            if (in_array((string) $name, self::CLIENT_AUTHENTICATION_PARAMETERS, true)) {
                continue;
            }

            $raw = implode('&', $rawPairs[$name] ?? []);
            parse_str($raw, $parsed);

            $encoded[] = ($parsed[$name] ?? null) === $value ? $raw : http_build_query([$name => $value], '', '&');
        }

        $query = implode('&', array_filter($encoded, static fn (string $parameter): bool => $parameter !== ''));
        $this->assertSize($query);

        return $query;
    }

    /**
     * @throws OAuthServerException
     */
    private function assertSize(string $encodedParameters): void
    {
        if (
            strlen($encodedParameters) > self::MAX_BYTES
            || substr_count($encodedParameters, '&') >= self::MAX_PARAMETERS
        ) {
            throw new OAuthServerException('The authorization request is too large.', 3, 'invalid_request', 413);
        }
    }

    /**
     * Read the raw body, up to just over the allowed size. Empty if it is not available.
     */
    private function readUrlEncodedBody(ServerRequestInterface $request): string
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

            while (strlen($contents) <= self::MAX_BYTES && ($chunk = $body->read(8192)) !== '') {
                $contents .= $chunk;
            }

            $body->seek($position);
        } catch (RuntimeException) {
            return '';
        }

        return $contents;
    }

    /**
     * The current time in whole seconds, as the lifetime of a request URI is given in seconds.
     */
    private static function now(): DateTimeImmutable
    {
        return (new DateTimeImmutable())->setTimestamp(time());
    }

    private static function withQuery(ServerRequestInterface $request, string $query): ServerRequestInterface
    {
        parse_str($query, $parameters);

        // Both are replaced, because extensions read repeated parameters from the URI
        return $request
            ->withUri($request->getUri()->withQuery($query), true)
            ->withQueryParams($parameters);
    }

    /**
     * @return non-empty-string|null Null if the request URI cannot have been issued by this server
     */
    private static function getReference(string $requestUri): ?string
    {
        return preg_match('/^' . self::REQUEST_URI_PREFIX . '([0-9a-f]{64})$/D', $requestUri, $matches) === 1
            ? $matches[1]
            : null;
    }

    /**
     * The same error in all cases, so that it does not tell whether a request URI exists.
     */
    private static function unusableRequestUri(): OAuthServerException
    {
        return OAuthServerException::invalidRequestUri(
            'The `request_uri` is unknown, expired, already used, or was issued to another client'
        );
    }
}
