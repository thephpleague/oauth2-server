<?php

/**
 * OAuth 2.0 Authorization Server Metadata (RFC 8414).
 *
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
use League\OAuth2\Server\AuthorizationServer;
use League\OAuth2\Server\Grant\AbstractAuthorizeGrant;
use League\OAuth2\Server\Grant\AuthCodeGrant;
use League\OAuth2\Server\Grant\DeviceCodeGrant;
use League\OAuth2\Server\Grant\PasswordGrant;
use League\OAuth2\Server\Grant\RefreshTokenGrant;
use League\Uri\Exceptions\SyntaxError;
use League\Uri\Uri;
use LogicException;
use Psr\Http\Message\ResponseInterface;

use function array_filter;
use function array_intersect;
use function array_unique;
use function array_values;
use function in_array;
use function is_array;
use function is_string;
use function json_encode;
use function preg_match;
use function rtrim;
use function sprintf;
use function str_contains;
use function strcspn;
use function strlen;
use function strtolower;
use function substr;

/**
 * Builds the metadata document described in RFC 8414 section 2.
 *
 * Use fromAuthorizationServer() wherever possible, so that the document
 * describes what the server actually does. Signed metadata (section 2.1) is not
 * supported.
 */
final class AuthorizationServerMetadata implements JsonSerializable
{
    /**
     * The members that have their own setter, in the order they are published.
     */
    private const TYPED_MEMBERS = [
        'issuer',
        'authorization_endpoint',
        'token_endpoint',
        'jwks_uri',
        'registration_endpoint',
        'scopes_supported',
        'response_types_supported',
        'response_modes_supported',
        'grant_types_supported',
        'token_endpoint_auth_methods_supported',
        'token_endpoint_auth_signing_alg_values_supported',
        'service_documentation',
        'ui_locales_supported',
        'op_policy_uri',
        'op_tos_uri',
        'revocation_endpoint',
        'revocation_endpoint_auth_methods_supported',
        'revocation_endpoint_auth_signing_alg_values_supported',
        'introspection_endpoint',
        'introspection_endpoint_auth_methods_supported',
        'introspection_endpoint_auth_signing_alg_values_supported',
        'code_challenge_methods_supported',
        'authorization_response_iss_parameter_supported',
        'device_authorization_endpoint',
        'protected_resources',
        'client_id_metadata_document_supported',
    ];

    /**
     * @var array<string, string|bool|list<string>>
     */
    private array $members = [];

    /**
     * @var array<string, mixed>
     */
    private array $additionalMembers = [];

    /**
     * @param string $issuer The issuer identifier: an https URL without query or fragment. Clients compare it
     *                       character by character (RFC 8414 section 3.3), so it is published exactly as given.
     *
     * @throws InvalidArgumentException
     */
    public function __construct(private string $issuer)
    {
        self::assertIssuer($issuer);

        $this->members['issuer'] = $issuer;
    }

    /**
     * Create metadata that describes the grants enabled on an authorization server.
     *
     * The values are read when this method is called, so call it after all
     * grants have been enabled and configured. It sets:
     *
     * - grant_types_supported, from the identifiers of the enabled grants;
     * - response_types_supported, response_modes_supported and code_challenge_methods_supported, from the
     *   enabled grants that implement AuthorizationEndpointMetadataInterface. Call the setters if a custom grant
     *   uses the authorization endpoint without implementing it. If no other grant uses the endpoint,
     *   response_types_supported is not set, and the document is refused until you do;
     * - token_endpoint_auth_methods_supported: client_secret_basic and client_secret_post, which the grants in
     *   this library accept, plus "none" if a grant is enabled that accepts public clients. Call
     *   setTokenEndpointAuthMethodsSupported() if your clients, or your custom grants, differ from that.
     *
     * The endpoint URLs are not known to the library and have to be set afterwards. That includes the device
     * authorization endpoint if the device code grant is enabled: RFC 8628 section 4 makes it optional, so the document
     * is not refused without it, but clients then cannot find out where to start.
     *
     * @throws LogicException If no grant is enabled or the issuer is invalid
     */
    public static function fromAuthorizationServer(AuthorizationServer $server, string $issuer): self
    {
        $grantTypes = [];
        $responseTypes = [];
        $responseModes = [];
        $codeChallengeMethods = [];
        $acceptsPublicClients = false;
        $responseTypesKnown = true;

        foreach ($server->getEnabledGrantTypes() as $grant) {
            $grantTypes[] = $grant->getIdentifier();

            if ($grant instanceof AuthorizationEndpointMetadataInterface) {
                $responseTypes = [...$responseTypes, ...array_values($grant->getSupportedResponseTypes())];
                $responseModes = [...$responseModes, ...array_values($grant->getSupportedResponseModes())];
                $codeChallengeMethods = [
                    ...$codeChallengeMethods,
                    ...array_values($grant->getSupportedCodeChallengeMethods()),
                ];
            } elseif ($grant instanceof AbstractAuthorizeGrant) {
                $responseTypesKnown = false;
            }

            $acceptsPublicClients = $acceptsPublicClients
                || $grant instanceof AuthCodeGrant
                || $grant instanceof DeviceCodeGrant
                || $grant instanceof PasswordGrant
                || $grant instanceof RefreshTokenGrant;
        }

        $metadata = (new self($issuer))
            ->setGrantTypesSupported($grantTypes)
            ->setCodeChallengeMethodsSupported($codeChallengeMethods);

        // An empty list would state that the authorization endpoint is not used
        if ($responseTypes !== [] || $responseTypesKnown) {
            $metadata->setResponseTypesSupported($responseTypes);
        }

        if ($responseModes !== []) {
            $metadata->setResponseModesSupported($responseModes);
        }

        // The implicit grant does not use the token endpoint
        if ($grantTypes !== ['implicit']) {
            $authMethods = ['client_secret_basic', 'client_secret_post'];

            if ($acceptsPublicClients) {
                $authMethods[] = 'none';
            }

            $metadata->setTokenEndpointAuthMethodsSupported($authMethods);
        }

        return $metadata;
    }

    /**
     * Get the URL the metadata of an issuer has to be published at.
     *
     * The well-known string is inserted between the host and the path of the
     * issuer, it is not appended (RFC 8414 section 3.1).
     *
     * @param string $suffix The registered well-known URI suffix (RFC 8414 section 3)
     *
     * @throws InvalidArgumentException
     */
    public static function getWellKnownUrl(string $issuer, string $suffix = 'oauth-authorization-server'): string
    {
        self::assertIssuer($issuer);

        if (preg_match('/^[A-Za-z0-9._~-]+$/D', $suffix) !== 1) {
            throw new InvalidArgumentException('The well-known URI suffix must be a single path segment');
        }

        $pathOffset = strlen('https://') + strcspn($issuer, '/', strlen('https://'));

        return substr($issuer, 0, $pathOffset)
            . '/.well-known/' . $suffix
            . rtrim(substr($issuer, $pathOffset), '/');
    }

    public function getIssuer(): string
    {
        return $this->issuer;
    }

    /**
     * Required if a supported grant type uses the authorization endpoint.
     */
    public function setAuthorizationEndpoint(string $url): self
    {
        return $this->setEndpoint('authorization_endpoint', $url);
    }

    /**
     * Required unless only the implicit grant type is supported.
     */
    public function setTokenEndpoint(string $url): self
    {
        return $this->setEndpoint('token_endpoint', $url);
    }

    public function setJwksUri(string $url): self
    {
        return $this->setEndpoint('jwks_uri', $url);
    }

    /**
     * Set the dynamic client registration endpoint (RFC 7591).
     */
    public function setRegistrationEndpoint(string $url): self
    {
        return $this->setEndpoint('registration_endpoint', $url);
    }

    /**
     * @param string[] $scopes
     */
    public function setScopesSupported(array $scopes): self
    {
        foreach ($scopes as $scope) {
            self::assertListValue('scopes_supported', $scope);

            // scope-token, RFC 6749 section 3.3
            if (preg_match('/^[\x21\x23-\x5B\x5D-\x7E]+$/D', $scope) !== 1) {
                throw new InvalidArgumentException('scopes_supported must list one valid scope per element');
            }
        }

        return $this->setList('scopes_supported', $scopes);
    }

    /**
     * Required. An empty list states that the authorization endpoint is not
     * used. The member is then omitted, because RFC 8414 section 3.2 forbids
     * empty arrays (see also RFC erratum 7793).
     *
     * @param string[] $responseTypes
     */
    public function setResponseTypesSupported(array $responseTypes): self
    {
        return $this->setList('response_types_supported', $responseTypes);
    }

    /**
     * If this is not set, clients assume "query" and "fragment".
     *
     * @param string[] $responseModes
     */
    public function setResponseModesSupported(array $responseModes): self
    {
        return $this->setListWithDefault('response_modes_supported', $responseModes);
    }

    /**
     * If this is not set, clients assume "authorization_code" and "implicit".
     *
     * @param string[] $grantTypes
     */
    public function setGrantTypesSupported(array $grantTypes): self
    {
        return $this->setListWithDefault('grant_types_supported', $grantTypes);
    }

    /**
     * If this is not set, clients assume "client_secret_basic". List "none" if
     * public clients can use the token endpoint.
     *
     * @param string[] $authMethods
     */
    public function setTokenEndpointAuthMethodsSupported(array $authMethods): self
    {
        return $this->setListWithDefault('token_endpoint_auth_methods_supported', $authMethods);
    }

    /**
     * Required if the token endpoint supports private_key_jwt or client_secret_jwt.
     *
     * @param string[] $algorithms
     */
    public function setTokenEndpointAuthSigningAlgValuesSupported(array $algorithms): self
    {
        return $this->setAlgorithms('token_endpoint_auth_signing_alg_values_supported', $algorithms);
    }

    public function setServiceDocumentation(string $url): self
    {
        return $this->setPage('service_documentation', $url);
    }

    /**
     * @param string[] $locales BCP 47 language tags
     */
    public function setUiLocalesSupported(array $locales): self
    {
        return $this->setList('ui_locales_supported', $locales);
    }

    public function setOpPolicyUri(string $url): self
    {
        return $this->setPage('op_policy_uri', $url);
    }

    public function setOpTosUri(string $url): self
    {
        return $this->setPage('op_tos_uri', $url);
    }

    /**
     * Set the token revocation endpoint (RFC 7009).
     */
    public function setRevocationEndpoint(string $url): self
    {
        return $this->setEndpoint('revocation_endpoint', $url);
    }

    /**
     * If this is not set, clients assume "client_secret_basic".
     *
     * @param string[] $authMethods
     */
    public function setRevocationEndpointAuthMethodsSupported(array $authMethods): self
    {
        return $this->setListWithDefault('revocation_endpoint_auth_methods_supported', $authMethods);
    }

    /**
     * Required if the revocation endpoint supports private_key_jwt or client_secret_jwt.
     *
     * @param string[] $algorithms
     */
    public function setRevocationEndpointAuthSigningAlgValuesSupported(array $algorithms): self
    {
        return $this->setAlgorithms('revocation_endpoint_auth_signing_alg_values_supported', $algorithms);
    }

    /**
     * Set the token introspection endpoint (RFC 7662).
     */
    public function setIntrospectionEndpoint(string $url): self
    {
        return $this->setEndpoint('introspection_endpoint', $url);
    }

    /**
     * @param string[] $authMethods Client authentication methods or access token types, e.g. "Bearer"
     */
    public function setIntrospectionEndpointAuthMethodsSupported(array $authMethods): self
    {
        return $this->setList('introspection_endpoint_auth_methods_supported', $authMethods);
    }

    /**
     * Required if the introspection endpoint supports private_key_jwt or client_secret_jwt.
     *
     * @param string[] $algorithms
     */
    public function setIntrospectionEndpointAuthSigningAlgValuesSupported(array $algorithms): self
    {
        return $this->setAlgorithms('introspection_endpoint_auth_signing_alg_values_supported', $algorithms);
    }

    /**
     * If this is not set or empty, clients conclude that PKCE is not supported.
     *
     * @param string[] $codeChallengeMethods
     */
    public function setCodeChallengeMethodsSupported(array $codeChallengeMethods): self
    {
        return $this->setList('code_challenge_methods_supported', $codeChallengeMethods);
    }

    /**
     * State whether authorization responses contain the "iss" parameter (RFC 9207 section 3).
     *
     * Only enable this if every authorization response, error responses
     * included, has an "iss" equal to the issuer of this metadata. Clients
     * reject responses without it.
     */
    public function setAuthorizationResponseIssParameterSupported(bool $supported = true): self
    {
        return $this->set('authorization_response_iss_parameter_supported', $supported);
    }

    /**
     * Set the device authorization endpoint (RFC 8628 section 4).
     */
    public function setDeviceAuthorizationEndpoint(string $url): self
    {
        return $this->setEndpoint('device_authorization_endpoint', $url);
    }

    /**
     * Set the protected resources that can be used with this server (RFC 9728 section 4).
     *
     * @param string[] $resources Resource identifiers: https URLs without a fragment
     */
    public function setProtectedResources(array $resources): self
    {
        foreach ($resources as $resource) {
            self::assertListValue('protected_resources', $resource);
            self::assertEndpoint('protected_resources', $resource);
        }

        return $this->setList('protected_resources', $resources);
    }

    /**
     * State whether a client_id can be the URL of a client metadata document
     * (draft-ietf-oauth-client-id-metadata-document).
     */
    public function setClientIdMetadataDocumentSupported(bool $supported = true): self
    {
        return $this->set('client_id_metadata_document_supported', $supported);
    }

    /**
     * Set a member that has no setter of its own, e.g. one that is defined by
     * another specification. Null and empty arrays are omitted from the document.
     *
     * @throws InvalidArgumentException If the member has its own setter. "signed_metadata" is refused as well,
     *                                  because its claims take precedence over all others (RFC 8414 section 2.1).
     */
    public function setAdditionalMember(string $name, mixed $value): self
    {
        if ($name === '' || $name === 'signed_metadata' || in_array($name, self::TYPED_MEMBERS, true)) {
            throw new InvalidArgumentException(sprintf('"%s" cannot be set as an additional member', $name));
        }

        $this->additionalMembers[$name] = $value;

        return $this;
    }

    /**
     * Get the members of the metadata document, without the unset and empty ones.
     *
     * @return array<string, mixed>
     *
     * @throws LogicException If the document would be invalid
     */
    public function toArray(): array
    {
        $this->validate();

        $document = [];

        foreach (self::TYPED_MEMBERS as $name) {
            $document[$name] = $this->members[$name] ?? null;
        }

        return array_filter(
            $document + $this->additionalMembers,
            static fn (mixed $value): bool => $value !== null && $value !== []
        );
    }

    /**
     * @return array<string, mixed>
     *
     * @throws LogicException If the document would be invalid
     */
    public function jsonSerialize(): array
    {
        return $this->toArray();
    }

    /**
     * Write the metadata response (RFC 8414 section 3.2).
     *
     * @throws LogicException If the document would be invalid
     */
    public function generateHttpResponse(ResponseInterface $response): ResponseInterface
    {
        try {
            $json = json_encode($this->toArray(), JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
        } catch (JsonException $e) {
            throw new LogicException('Error encountered JSON encoding the authorization server metadata', 0, $e);
        }

        $response = $response
            ->withStatus(200)
            ->withHeader('content-type', 'application/json');

        $response->getBody()->write($json);

        return $response;
    }

    /**
     * @throws LogicException
     */
    private function validate(): void
    {
        if (!isset($this->members['response_types_supported'])) {
            throw new LogicException('response_types_supported is required');
        }

        // The default if the member is omitted, RFC 8414 section 2
        $grantTypes = $this->getList('grant_types_supported') ?? ['authorization_code', 'implicit'];
        $responseTypes = $this->getList('response_types_supported') ?? [];

        if ($responseTypes !== [] || array_intersect($grantTypes, ['authorization_code', 'implicit']) !== []) {
            if ($responseTypes === []) {
                throw new LogicException(
                    'response_types_supported cannot be empty if a grant type uses the authorization endpoint'
                );
            }

            if (!isset($this->members['authorization_endpoint'])) {
                throw new LogicException(
                    'authorization_endpoint is required if a grant type uses the authorization endpoint'
                );
            }
        }

        if ($grantTypes !== ['implicit'] && !isset($this->members['token_endpoint'])) {
            throw new LogicException('token_endpoint is required unless only the implicit grant type is supported');
        }

        foreach (['token', 'revocation', 'introspection'] as $endpoint) {
            $authMethods = $this->getList($endpoint . '_endpoint_auth_methods_supported') ?? [];
            $algorithmsMember = $endpoint . '_endpoint_auth_signing_alg_values_supported';

            if (
                array_intersect($authMethods, ['private_key_jwt', 'client_secret_jwt']) !== []
                && ($this->getList($algorithmsMember) ?? []) === []
            ) {
                throw new LogicException(
                    sprintf('%s is required with private_key_jwt and client_secret_jwt', $algorithmsMember)
                );
            }
        }
    }

    /**
     * @return list<string>|null
     */
    private function getList(string $name): ?array
    {
        $value = $this->members[$name] ?? null;

        return is_array($value) ? $value : null;
    }

    /**
     * @param string|bool|list<string> $value
     */
    private function set(string $name, string|bool|array $value): self
    {
        $this->members[$name] = $value;

        return $this;
    }

    /**
     * @param string[] $values
     */
    private function setList(string $name, array $values): self
    {
        foreach ($values as $value) {
            self::assertListValue($name, $value);
        }

        return $this->set($name, array_values(array_unique($values)));
    }

    /**
     * Set a list that cannot be empty: it would have to be omitted, and
     * clients would then assume the default value of RFC 8414 section 2.
     *
     * @param string[] $values
     */
    private function setListWithDefault(string $name, array $values): self
    {
        if ($values === []) {
            throw new InvalidArgumentException(
                sprintf('%s cannot be empty, clients would assume its default value', $name)
            );
        }

        return $this->setList($name, $values);
    }

    /**
     * @param string[] $algorithms
     */
    private function setAlgorithms(string $name, array $algorithms): self
    {
        foreach ($algorithms as $algorithm) {
            self::assertListValue($name, $algorithm);

            if (strtolower($algorithm) === 'none') {
                throw new InvalidArgumentException(sprintf('%s must not contain "none"', $name));
            }
        }

        return $this->setList($name, $algorithms);
    }

    private function setEndpoint(string $name, string $url): self
    {
        self::assertEndpoint($name, $url);

        return $this->set($name, $url);
    }

    /**
     * Set the URL of a page that is meant for people, which may use http and have a fragment.
     */
    private function setPage(string $name, string $url): self
    {
        self::assertUrl($name, $url, ['https', 'http']);

        return $this->set($name, $url);
    }

    /**
     * The array types are not checked by PHP, so the value can be anything.
     *
     * @phpstan-assert non-empty-string $value
     */
    private static function assertListValue(string $name, mixed $value): void
    {
        if (!is_string($value) || $value === '' || preg_match('//u', $value) !== 1) {
            throw new InvalidArgumentException(sprintf('%s must only contain non-empty UTF-8 strings', $name));
        }
    }

    private static function assertIssuer(string $issuer): void
    {
        self::assertEndpoint('issuer', $issuer);

        if (str_contains($issuer, '?')) {
            throw new InvalidArgumentException('issuer must not have a query component');
        }
    }

    /**
     * The specifications of all endpoints require TLS, e.g. RFC 6749 sections 3.1 and 3.2.
     */
    private static function assertEndpoint(string $name, string $url): void
    {
        self::assertUrl($name, $url, ['https']);

        if (str_contains($url, '#')) {
            throw new InvalidArgumentException(sprintf('%s must not have a fragment component', $name));
        }
    }

    /**
     * @param string[] $schemes
     */
    private static function assertUrl(string $name, string $url, array $schemes): void
    {
        // Only the characters of RFC 3986, so no whitespace, control characters or backslashes
        if (preg_match('/^(?:[A-Za-z0-9._~:\/?#\[\]@!$&\'()*+,;=-]|%[0-9A-Fa-f]{2})+$/D', $url) !== 1) {
            throw new InvalidArgumentException(sprintf('%s must be a valid URL', $name));
        }

        try {
            $uri = Uri::new($url);
        } catch (SyntaxError $exception) {
            throw new InvalidArgumentException(sprintf('%s must be a valid URL', $name), 0, $exception);
        }

        if (
            !in_array($uri->getScheme(), $schemes, true)
            || in_array($uri->getHost(), [null, ''], true)
            || $uri->getUserInfo() !== null
            || $uri->getPort() > 65535
        ) {
            throw new InvalidArgumentException(
                sprintf('%s must be an absolute %s URL without user information', $name, $schemes[0])
            );
        }
    }
}
