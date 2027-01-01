<?php

/**
 * @author      Alex Bilbie <hello@alexbilbie.com>
 * @copyright   Copyright (c) Alex Bilbie
 * @license     http://mit-license.org/
 *
 * @link        https://github.com/thephpleague/oauth2-server
 */

declare(strict_types=1);

namespace League\OAuth2\Server\Metadata;

use InvalidArgumentException;
use JsonException;
use JsonSerializable;
use Psr\Http\Message\ResponseInterface;

use function array_diff;
use function array_filter;
use function explode;
use function in_array;
use function is_string;
use function json_encode;
use function preg_match;
use function sprintf;
use function str_contains;
use function str_starts_with;
use function strcspn;
use function strlen;
use function strtolower;
use function substr;

/**
 * OAuth 2.0 Protected Resource Metadata (RFC 9728).
 *
 * Signed metadata (section 2.2) is not supported.
 *
 * The document only tells clients about the resource. Publishing it does not
 * make ResourceServer check that an access token was issued for the resource:
 * without such a check, a token for another resource of the same authorization
 * server is accepted as well (section 7.4). If there is more than one resource,
 * the application has to check the audience of the token itself.
 */
final class ProtectedResourceMetadata implements JsonSerializable
{
    /**
     * Parameters which have a dedicated setter.
     */
    private const TYPED_PARAMETERS = [
        'resource',
        'authorization_servers',
        'jwks_uri',
        'scopes_supported',
        'bearer_methods_supported',
        'resource_signing_alg_values_supported',
        'resource_name',
        'resource_documentation',
        'resource_policy_uri',
        'resource_tos_uri',
        'tls_client_certificate_bound_access_tokens',
        'authorization_details_types_supported',
        'dpop_signing_alg_values_supported',
        'dpop_bound_access_tokens_required',
    ];

    /**
     * Typed parameters which may also be given per language (section 2.1).
     */
    private const LOCALIZABLE_PARAMETERS = [
        'resource_name',
        'resource_documentation',
        'resource_policy_uri',
        'resource_tos_uri',
    ];

    /**
     * @var array<string, mixed>
     */
    private array $parameters;

    /**
     * @param string $resource The resource identifier: an https URL without a
     *                         fragment (section 1.2). A query component is
     *                         allowed but discouraged. Clients require it to be
     *                         identical to the identifier they know the
     *                         resource by, so it is published exactly as given.
     *
     * @throws InvalidArgumentException
     */
    public function __construct(string $resource)
    {
        $this->parameters = [
            'resource' => ParameterValidator::httpsUrl('resource', $resource),
            // The only method BearerTokenValidator accepts
            'bearer_methods_supported' => ['header'],
        ];
    }

    /**
     * Returns the URL at which the metadata of a resource must be available.
     *
     * The well-known path is inserted between the host and the path and/or
     * query of the resource identifier (section 3.1), not appended to it.
     *
     * @param string $suffix The registered well-known URI suffix (section 3)
     *
     * @throws InvalidArgumentException
     */
    public static function getWellKnownUrl(string $resource, string $suffix = 'oauth-protected-resource'): string
    {
        ParameterValidator::httpsUrl('resource', $resource);

        if (preg_match('/\A[A-Za-z0-9._~-]+\z/', $suffix) !== 1) {
            throw new InvalidArgumentException('The well-known URI suffix must be a single path segment');
        }

        $hostEnd = strlen('https://') + strcspn($resource, '/?', strlen('https://'));
        $pathAndQuery = substr($resource, $hostEnd);

        // Only a slash that terminates the host is removed, not one that ends a path
        if ($pathAndQuery === '/' || str_starts_with($pathAndQuery, '/?')) {
            $pathAndQuery = substr($pathAndQuery, 1);
        }

        return substr($resource, 0, $hostEnd) . '/.well-known/' . $suffix . $pathAndQuery;
    }

    /**
     * @param list<string> $authorizationServers Issuer identifiers, which are
     *                                           https URLs without a query or
     *                                           fragment (RFC 8414, section 2)
     *
     * @throws InvalidArgumentException
     */
    public function setAuthorizationServers(array $authorizationServers): self
    {
        $authorizationServers = ParameterValidator::stringList('authorization_servers', $authorizationServers);

        foreach ($authorizationServers as $issuer) {
            ParameterValidator::httpsUrl('authorization_servers', $issuer);

            if (str_contains($issuer, '?')) {
                throw new InvalidArgumentException('`authorization_servers` must not contain a query');
            }
        }

        $this->parameters['authorization_servers'] = $authorizationServers;

        return $this;
    }

    /**
     * @param string $jwksUri URL of the keys of the resource server itself, not
     *                        those of the authorization server
     *
     * @throws InvalidArgumentException
     */
    public function setJwksUri(string $jwksUri): self
    {
        $this->parameters['jwks_uri'] = ParameterValidator::httpsUrl('jwks_uri', $jwksUri);

        return $this;
    }

    /**
     * @param list<string> $scopes
     *
     * @throws InvalidArgumentException
     */
    public function setScopesSupported(array $scopes): self
    {
        $this->parameters['scopes_supported'] = ParameterValidator::scopes('scopes_supported', $scopes);

        return $this;
    }

    /**
     * Defaults to `header`, the only method BearerTokenValidator accepts. Only
     * change this when using a custom authorization validator.
     *
     * An empty list omits the parameter (section 3.2), which makes no statement
     * about the supported methods.
     *
     * @param list<string> $methods Any of `header`, `body` and `query`
     *
     * @throws InvalidArgumentException
     */
    public function setBearerMethodsSupported(array $methods): self
    {
        $methods = ParameterValidator::stringList('bearer_methods_supported', $methods);

        if (array_diff($methods, ['header', 'body', 'query']) !== []) {
            throw new InvalidArgumentException(
                '`bearer_methods_supported` must only contain `header`, `body` and `query`'
            );
        }

        $this->parameters['bearer_methods_supported'] = $methods;

        return $this;
    }

    /**
     * @param list<string> $algorithms JWS algorithms, `none` is not allowed
     *
     * @throws InvalidArgumentException
     */
    public function setResourceSigningAlgValuesSupported(array $algorithms): self
    {
        $this->parameters['resource_signing_alg_values_supported'] = $this->validateAlgorithms(
            'resource_signing_alg_values_supported',
            $algorithms
        );

        return $this;
    }

    /**
     * @throws InvalidArgumentException
     */
    public function setResourceName(string $name): self
    {
        $this->parameters['resource_name'] = $this->validateLocalizable('resource_name', $name);

        return $this;
    }

    /**
     * @throws InvalidArgumentException
     */
    public function setResourceDocumentation(string $url): self
    {
        $this->parameters['resource_documentation'] = $this->validateLocalizable('resource_documentation', $url);

        return $this;
    }

    /**
     * @throws InvalidArgumentException
     */
    public function setResourcePolicyUri(string $url): self
    {
        $this->parameters['resource_policy_uri'] = $this->validateLocalizable('resource_policy_uri', $url);

        return $this;
    }

    /**
     * @throws InvalidArgumentException
     */
    public function setResourceTosUri(string $url): self
    {
        $this->parameters['resource_tos_uri'] = $this->validateLocalizable('resource_tos_uri', $url);

        return $this;
    }

    public function setTlsClientCertificateBoundAccessTokens(bool $supported): self
    {
        $this->parameters['tls_client_certificate_bound_access_tokens'] = $supported;

        return $this;
    }

    /**
     * @param list<string> $types
     *
     * @throws InvalidArgumentException
     */
    public function setAuthorizationDetailsTypesSupported(array $types): self
    {
        $this->parameters['authorization_details_types_supported'] = ParameterValidator::stringList(
            'authorization_details_types_supported',
            $types
        );

        return $this;
    }

    /**
     * @param list<string> $algorithms Asymmetric JWS algorithms. `none` and
     *                                 MACs cannot be used for DPoP proofs
     *                                 (RFC 9449, section 4.2)
     *
     * @throws InvalidArgumentException
     */
    public function setDpopSigningAlgValuesSupported(array $algorithms): self
    {
        $algorithms = $this->validateAlgorithms('dpop_signing_alg_values_supported', $algorithms);

        foreach ($algorithms as $algorithm) {
            if (preg_match('/\AHS\d/i', $algorithm) === 1) {
                throw new InvalidArgumentException(
                    '`dpop_signing_alg_values_supported` must not contain symmetric algorithms'
                );
            }
        }

        $this->parameters['dpop_signing_alg_values_supported'] = $algorithms;

        return $this;
    }

    public function setDpopBoundAccessTokensRequired(bool $required): self
    {
        $this->parameters['dpop_bound_access_tokens_required'] = $required;

        return $this;
    }

    /**
     * Set a parameter without a dedicated setter, or a language specific variant
     * of a human-readable one such as `resource_name#it` (section 2.1).
     *
     * @param mixed $value Any value that can be encoded as JSON. Null, an empty
     *                     string and an empty array omit the parameter.
     *
     * @throws InvalidArgumentException If the parameter has a dedicated setter or is invalid. `signed_metadata` is
     *                                  refused as well, because its claims take precedence over all other
     *                                  parameters (section 2.2).
     */
    public function setAdditionalMember(string $name, mixed $value): self
    {
        ParameterValidator::text('name', $name);

        [$baseName, $languageTag] = explode('#', $name, 2) + [1 => null];

        if (
            $baseName === ''
            || ($languageTag !== null && preg_match('/\A[A-Za-z]{1,8}(?:-[A-Za-z0-9]{1,8})*\z/', $languageTag) !== 1)
        ) {
            throw new InvalidArgumentException('The parameter name or its language tag is invalid');
        }

        if ($baseName === 'signed_metadata') {
            throw new InvalidArgumentException('Signed metadata is not supported');
        }

        if (in_array($baseName, self::TYPED_PARAMETERS, true)) {
            if ($languageTag === null) {
                throw new InvalidArgumentException(sprintf('Use the dedicated setter for `%s`', $baseName));
            }

            if (!in_array($baseName, self::LOCALIZABLE_PARAMETERS, true)) {
                throw new InvalidArgumentException(sprintf('`%s` cannot have a language tag', $baseName));
            }

            if (!self::isEmpty($value)) {
                if (!is_string($value)) {
                    throw new InvalidArgumentException(sprintf('`%s` must be a string', $name));
                }

                $value = $this->validateLocalizable($baseName, $value);
            }
        }

        try {
            json_encode($value, JSON_THROW_ON_ERROR);
        } catch (JsonException $exception) {
            throw new InvalidArgumentException(sprintf('`%s` cannot be encoded as JSON', $name), 0, $exception);
        }

        $this->parameters[$name] = $value;

        return $this;
    }

    /**
     * Parameters without a value are omitted (section 3.2).
     *
     * @return array<string, mixed>
     */
    public function toArray(): array
    {
        return array_filter(
            $this->parameters,
            static fn (mixed $value): bool => !self::isEmpty($value)
        );
    }

    /**
     * @return array<string, mixed>
     */
    public function jsonSerialize(): array
    {
        return $this->toArray();
    }

    /**
     * Fill the response to a GET request to the well-known URL (section 3.2).
     *
     * Caching headers (section 7.10) are left to the application.
     *
     * @throws JsonException
     */
    public function generateHttpResponse(ResponseInterface $response): ResponseInterface
    {
        $response->getBody()->write(json_encode($this, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES));

        return $response
            ->withStatus(200)
            ->withHeader('Content-Type', 'application/json');
    }

    private static function isEmpty(mixed $value): bool
    {
        return in_array($value, [null, '', []], true);
    }

    /**
     * @param array<array-key, mixed> $algorithms
     *
     * @return list<string>
     *
     * @throws InvalidArgumentException
     */
    private function validateAlgorithms(string $name, array $algorithms): array
    {
        $algorithms = ParameterValidator::stringList($name, $algorithms);

        foreach ($algorithms as $algorithm) {
            if (strtolower($algorithm) === 'none') {
                throw new InvalidArgumentException(sprintf('`%s` must not contain `none`', $name));
            }
        }

        return $algorithms;
    }

    /**
     * @throws InvalidArgumentException
     */
    private function validateLocalizable(string $baseName, string $value): string
    {
        return $baseName === 'resource_name'
            ? ParameterValidator::text($baseName, $value)
            : ParameterValidator::pageUrl($baseName, $value);
    }
}
