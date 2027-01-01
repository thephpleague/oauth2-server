<?php

/**
 * @author      Hafez Divandari <hafezdivandari@gmail.com>
 * @copyright   Copyright (c) Alex Bilbie
 * @license     http://mit-license.org/
 *
 * @link        https://github.com/thephpleague/oauth2-server
 */

declare(strict_types=1);

namespace League\OAuth2\Server\Handlers;

use InvalidArgumentException;
use League\OAuth2\Server\AbstractHandler;
use League\OAuth2\Server\AuthorizationValidators\BearerTokenValidator;
use League\OAuth2\Server\AuthorizationValidators\BearerTokenValidatorInterface;
use League\OAuth2\Server\CryptKeyInterface;
use League\OAuth2\Server\Entities\ClientEntityInterface;
use League\OAuth2\Server\Exception\OAuthServerException;
use Psr\Http\Message\ServerRequestInterface;
use SensitiveParameter;

use function array_values;

/**
 * Token lookup shared by the revocation (RFC 7009) and introspection (RFC 7662) endpoints.
 */
abstract class AbstractTokenHandler extends AbstractHandler implements TokenHandlerInterface
{
    private CryptKeyInterface $publicKey;

    private ?BearerTokenValidatorInterface $bearerTokenValidator = null;

    public function setPublicKey(CryptKeyInterface $publicKey): void
    {
        $this->publicKey = $publicKey;
    }

    /**
     * Replace the default JWT validator, e.g. to support opaque access tokens.
     *
     * The same validator can serve both endpoints. It should accept a token that has expired or is not valid yet,
     * because the revocation endpoint cannot revoke what the validator rejects. The introspection endpoint checks the
     * validity period itself, from the "exp" and "nbf" that the validator returns.
     */
    public function setBearerTokenValidator(BearerTokenValidatorInterface $bearerTokenValidator): void
    {
        $this->bearerTokenValidator = $bearerTokenValidator;
    }

    protected function getBearerTokenValidator(): BearerTokenValidatorInterface
    {
        $validator = $this->bearerTokenValidator ?? $this->createBearerTokenValidator();

        if ($validator instanceof BearerTokenValidator) {
            $validator->setPublicKey($this->publicKey);
        }

        return $validator;
    }

    /**
     * The validator to use unless setBearerTokenValidator() was called.
     */
    protected function createBearerTokenValidator(): BearerTokenValidatorInterface
    {
        return new BearerTokenValidator($this->accessTokenRepository);
    }

    /**
     * Find out what the "token" request parameter is, and return its type and data.
     *
     * An access token is returned if the validator accepts it, which may be outside its validity period. A
     * refresh token is returned as soon as it is authentic: it may be expired or revoked. Both may belong to
     * another client. Callers must check whatever matters to them.
     *
     * Returns null if the value is not a token of this server. Failures to find out, such as an
     * unavailable database, are thrown, so that they are never mistaken for an invalid token.
     *
     * @return array{type: non-empty-string, data: array<non-empty-string, mixed>}|null
     *
     * @throws OAuthServerException
     */
    protected function resolveToken(ServerRequestInterface $request): ?array
    {
        $token = $this->getRequestParameter('token', $request)
            ?? throw OAuthServerException::invalidRequest('token');

        // The hint only decides which type is tried first: the search always extends to the other type,
        // and an unknown or malformed hint is ignored (RFC 7009, sections 2.1 and 2.2).
        $tokenTypeHint = ((array) $request->getParsedBody())['token_type_hint'] ?? null;

        if ($tokenTypeHint === 'refresh_token') {
            return $this->resolveRefreshToken($token) ?? $this->resolveAccessToken($request, $token);
        }

        return $this->resolveAccessToken($request, $token) ?? $this->resolveRefreshToken($token);
    }

    /**
     * Whether the token was issued to the given client.
     *
     * A "client_id" always decides. Without it the first audience is the client, as for the access tokens
     * issued by this library. Further audiences are resource servers, which do not own the token.
     *
     * @param array<non-empty-string, mixed> $tokenData
     */
    protected function isIssuedTo(ClientEntityInterface $client, array $tokenData): bool
    {
        $issuedTo = $tokenData['client_id'] ?? array_values((array) ($tokenData['aud'] ?? []))[0] ?? null;

        return $issuedTo === $client->getIdentifier();
    }

    /**
     * @return array{type: non-empty-string, data: array<non-empty-string, mixed>}|null
     */
    private function resolveRefreshToken(
        #[SensitiveParameter]
        string $refreshToken
    ): ?array {
        try {
            $payload = $this->decrypt($refreshToken);
        } catch (InvalidArgumentException) {
            // Not encrypted by this server. A missing key or a broken environment is a LogicException.
            return null;
        }

        try {
            return ['type' => 'refresh_token', 'data' => $this->decodeRefreshTokenPayload($payload)];
        } catch (OAuthServerException) {
            return null;
        }
    }

    /**
     * @param non-empty-string $accessToken
     *
     * @return array{type: non-empty-string, data: array<non-empty-string, mixed>}|null
     *
     * @throws OAuthServerException
     */
    private function resolveAccessToken(
        ServerRequestInterface $request,
        #[SensitiveParameter]
        string $accessToken
    ): ?array {
        try {
            return [
                'type' => 'access_token',
                'data' => $this->getBearerTokenValidator()->validateBearerToken($request, $accessToken),
            ];
        } catch (OAuthServerException $exception) {
            if ($exception->getHttpStatusCode() >= 500) {
                throw $exception;
            }

            return null;
        }
    }
}
