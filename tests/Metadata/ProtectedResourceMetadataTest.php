<?php

declare(strict_types=1);

namespace LeagueTests\Metadata;

use Closure;
use InvalidArgumentException;
use Laminas\Diactoros\Response;
use League\OAuth2\Server\Metadata\ParameterValidator;
use League\OAuth2\Server\Metadata\ProtectedResourceMetadata;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

use function json_decode;
use function json_encode;

class ProtectedResourceMetadataTest extends TestCase
{
    private const RESOURCE = 'https://resource.example.com/api';

    public function testMinimalDocument(): void
    {
        self::assertSame(
            ['resource' => self::RESOURCE, 'bearer_methods_supported' => ['header']],
            (new ProtectedResourceMetadata(self::RESOURCE))->toArray()
        );
    }

    public function testFullDocument(): void
    {
        $metadata = (new ProtectedResourceMetadata(self::RESOURCE))
            ->setAuthorizationServers(['https://as1.example.com', 'https://as2.example.net/tenant'])
            ->setJwksUri('https://resource.example.com/jwks.json')
            ->setScopesSupported(['profile', 'urn:example:channel=HBO&urn:example:rating=G,PG-13', 'profile'])
            ->setBearerMethodsSupported(['header', 'body'])
            ->setResourceSigningAlgValuesSupported(['RS256'])
            ->setResourceName('My Resource')
            ->setResourceDocumentation('https://resource.example.com/docs#start')
            ->setResourcePolicyUri('https://resource.example.com/policy')
            ->setResourceTosUri('http://resource.example.com/tos')
            ->setTlsClientCertificateBoundAccessTokens(false)
            ->setAuthorizationDetailsTypesSupported(['payment_initiation'])
            ->setDpopSigningAlgValuesSupported(['ES256'])
            ->setDpopBoundAccessTokensRequired(true)
            ->setAdditionalMember('resource_name#it', 'La mia bella risorsa')
            ->setAdditionalMember('resource_documentation#fr-CA', 'https://resource.example.com/fr')
            ->setAdditionalMember('example_parameter', ['a' => 1]);

        $expected = [
            'resource' => self::RESOURCE,
            'bearer_methods_supported' => ['header', 'body'],
            'authorization_servers' => ['https://as1.example.com', 'https://as2.example.net/tenant'],
            'jwks_uri' => 'https://resource.example.com/jwks.json',
            'scopes_supported' => ['profile', 'urn:example:channel=HBO&urn:example:rating=G,PG-13'],
            'resource_signing_alg_values_supported' => ['RS256'],
            'resource_name' => 'My Resource',
            'resource_documentation' => 'https://resource.example.com/docs#start',
            'resource_policy_uri' => 'https://resource.example.com/policy',
            'resource_tos_uri' => 'http://resource.example.com/tos',
            'tls_client_certificate_bound_access_tokens' => false,
            'authorization_details_types_supported' => ['payment_initiation'],
            'dpop_signing_alg_values_supported' => ['ES256'],
            'dpop_bound_access_tokens_required' => true,
            'resource_name#it' => 'La mia bella risorsa',
            'resource_documentation#fr-CA' => 'https://resource.example.com/fr',
            'example_parameter' => ['a' => 1],
        ];

        self::assertSame($expected, $metadata->toArray());
        self::assertSame($expected, json_decode((string) json_encode($metadata), true));
    }

    public function testEmptyParametersAreOmitted(): void
    {
        $metadata = new ProtectedResourceMetadata(self::RESOURCE);
        $metadata->setAuthorizationServers([]);
        $metadata->setScopesSupported([]);
        $metadata->setBearerMethodsSupported([]);
        $metadata->setResourceSigningAlgValuesSupported([]);
        $metadata->setAuthorizationDetailsTypesSupported([]);
        $metadata->setDpopSigningAlgValuesSupported([]);
        $metadata->setAdditionalMember('null', null);
        $metadata->setAdditionalMember('string', '');
        $metadata->setAdditionalMember('array', []);
        $metadata->setAdditionalMember('false', false);
        $metadata->setAdditionalMember('zero', 0);

        self::assertSame(['resource' => self::RESOURCE, 'false' => false, 'zero' => 0], $metadata->toArray());
    }

    public function testLocalizedParameterCanBeRemoved(): void
    {
        $metadata = new ProtectedResourceMetadata(self::RESOURCE);
        $before = $metadata->toArray();

        foreach ([null, '', []] as $empty) {
            $metadata->setAdditionalMember('resource_name#it', 'La mia bella risorsa');
            self::assertNotSame($before, $metadata->toArray());

            $metadata->setAdditionalMember('resource_name#it', $empty);
            self::assertSame($before, $metadata->toArray());
        }
    }

    public function testGenerateHttpResponse(): void
    {
        $metadata = new ProtectedResourceMetadata(self::RESOURCE);
        $response = $metadata->generateHttpResponse(new Response('php://memory', 404));

        self::assertSame(200, $response->getStatusCode());
        self::assertSame(['application/json'], $response->getHeader('Content-Type'));
        self::assertSame(
            '{"resource":"https://resource.example.com/api","bearer_methods_supported":["header"]}',
            (string) $response->getBody()
        );
    }

    public function testListsMustContainStrings(): void
    {
        $this->expectException(InvalidArgumentException::class);

        ParameterValidator::stringList('authorization_servers', [1]);
    }

    #[DataProvider('wellKnownUrls')]
    public function testGetWellKnownUrl(string $resource, string $expected): void
    {
        self::assertSame($expected, ProtectedResourceMetadata::getWellKnownUrl($resource));
    }

    /**
     * @return array<string, array{string, string}>
     */
    public static function wellKnownUrls(): array
    {
        $base = 'https://r.example.com/.well-known/oauth-protected-resource';

        return [
            'host' => ['https://r.example.com', $base],
            'terminating slash' => ['https://r.example.com/', $base],
            'path' => ['https://r.example.com/resource1', $base . '/resource1'],
            'path with trailing slash' => ['https://r.example.com/a/b/', $base . '/a/b/'],
            'query' => ['https://r.example.com?a=/b', $base . '?a=/b'],
            'terminating slash and query' => ['https://r.example.com/?a=b', $base . '?a=b'],
            'path and query' => ['https://r.example.com/a?b=c?d', $base . '/a?b=c?d'],
            'IPv6 and port' => ['https://[::1]:8443/a', 'https://[::1]:8443/.well-known/oauth-protected-resource/a'],
        ];
    }

    public function testGetWellKnownUrlWithOtherSuffix(): void
    {
        self::assertSame(
            'https://r.example.com/.well-known/example-protected-resource/a',
            ProtectedResourceMetadata::getWellKnownUrl('https://r.example.com/a', 'example-protected-resource')
        );

        $this->expectException(InvalidArgumentException::class);

        ProtectedResourceMetadata::getWellKnownUrl('https://r.example.com/a', '../a');
    }

    #[DataProvider('invalidResources')]
    public function testInvalidResource(string $resource): void
    {
        $this->expectException(InvalidArgumentException::class);

        new ProtectedResourceMetadata($resource);
    }

    #[DataProvider('invalidResources')]
    public function testGetWellKnownUrlRejectsInvalidResource(string $resource): void
    {
        $this->expectException(InvalidArgumentException::class);

        ProtectedResourceMetadata::getWellKnownUrl($resource);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function invalidResources(): array
    {
        return [
            'empty' => [''],
            'http' => ['http://resource.example.com'],
            'relative' => ['/api'],
            'no scheme' => ['//resource.example.com'],
            'no host' => ['https:///api'],
            'fragment' => ['https://resource.example.com/#a'],
            'empty fragment' => ['https://resource.example.com/#'],
            'user information' => ['https://user:secret@resource.example.com'],
            'line break' => ["https://resource.example.com/\r\nX-Injected: 1"],
            'trailing line feed' => ["https://resource.example.com\n"],
            'quote' => ['https://resource.example.com/"'],
            'backslash' => ['https://resource.example.com\\@evil.example'],
            'non-ASCII' => ['https://resource.example.com/é'],
            'invalid percent-encoding' => ['https://resource.example.com/%zz'],
        ];
    }

    /**
     * @param Closure(ProtectedResourceMetadata): ProtectedResourceMetadata $set
     */
    #[DataProvider('invalidParameters')]
    public function testInvalidParameter(Closure $set): void
    {
        $metadata = new ProtectedResourceMetadata(self::RESOURCE);
        $before = $metadata->toArray();

        try {
            $set($metadata);
            self::fail('The parameter should have been rejected');
        } catch (InvalidArgumentException) {
            self::assertSame($before, $metadata->toArray());
        }
    }

    /**
     * @return array<string, array{Closure(ProtectedResourceMetadata): ProtectedResourceMetadata}>
     */
    public static function invalidParameters(): array
    {
        return [
            'http issuer' => [static fn (ProtectedResourceMetadata $m): ProtectedResourceMetadata => $m->setAuthorizationServers(['http://as.example.com'])],
            'issuer with query' => [static fn (ProtectedResourceMetadata $m): ProtectedResourceMetadata => $m->setAuthorizationServers(['https://as.example.com?a'])],
            'issuer with fragment' => [static fn (ProtectedResourceMetadata $m): ProtectedResourceMetadata => $m->setAuthorizationServers(['https://as.example.com#a'])],
            'http jwks_uri' => [static fn (ProtectedResourceMetadata $m): ProtectedResourceMetadata => $m->setJwksUri('http://resource.example.com/jwks')],
            'scope with space' => [static fn (ProtectedResourceMetadata $m): ProtectedResourceMetadata => $m->setScopesSupported(['a b'])],
            'unknown bearer method' => [static fn (ProtectedResourceMetadata $m): ProtectedResourceMetadata => $m->setBearerMethodsSupported(['cookie'])],
            'signing algorithm none' => [static fn (ProtectedResourceMetadata $m): ProtectedResourceMetadata => $m->setResourceSigningAlgValuesSupported(['RS256', 'none'])],
            'DPoP algorithm none' => [static fn (ProtectedResourceMetadata $m): ProtectedResourceMetadata => $m->setDpopSigningAlgValuesSupported(['None'])],
            'symmetric DPoP algorithm' => [static fn (ProtectedResourceMetadata $m): ProtectedResourceMetadata => $m->setDpopSigningAlgValuesSupported(['HS256'])],
            'symmetric DPoP algorithm HS384' => [static fn (ProtectedResourceMetadata $m): ProtectedResourceMetadata => $m->setDpopSigningAlgValuesSupported(['HS384'])],
            'symmetric DPoP algorithm HS512' => [static fn (ProtectedResourceMetadata $m): ProtectedResourceMetadata => $m->setDpopSigningAlgValuesSupported(['HS512'])],
            'symmetric DPoP algorithm hs256' => [static fn (ProtectedResourceMetadata $m): ProtectedResourceMetadata => $m->setDpopSigningAlgValuesSupported(['hs256'])],
            'empty name' => [static fn (ProtectedResourceMetadata $m): ProtectedResourceMetadata => $m->setResourceName('')],
            'name of invalid UTF-8' => [static fn (ProtectedResourceMetadata $m): ProtectedResourceMetadata => $m->setResourceName("\xFF")],
            'documentation scheme' => [static fn (ProtectedResourceMetadata $m): ProtectedResourceMetadata => $m->setResourceDocumentation('javascript://example.com/%0Aalert(1)')],
            'relative policy' => [static fn (ProtectedResourceMetadata $m): ProtectedResourceMetadata => $m->setResourcePolicyUri('/policy')],
            'relative terms of service' => [static fn (ProtectedResourceMetadata $m): ProtectedResourceMetadata => $m->setResourceTosUri('tos')],
            'empty authorization details type' => [static fn (ProtectedResourceMetadata $m): ProtectedResourceMetadata => $m->setAuthorizationDetailsTypesSupported([''])],
            'generic resource' => [static fn (ProtectedResourceMetadata $m): ProtectedResourceMetadata => $m->setAdditionalMember('resource', 'https://evil.example')],
            'generic typed parameter' => [static fn (ProtectedResourceMetadata $m): ProtectedResourceMetadata => $m->setAdditionalMember('dpop_bound_access_tokens_required', false)],
            'generic parameter removal' => [static fn (ProtectedResourceMetadata $m): ProtectedResourceMetadata => $m->setAdditionalMember('resource', null)],
            'language of a parameter that has none' => [static fn (ProtectedResourceMetadata $m): ProtectedResourceMetadata => $m->setAdditionalMember('jwks_uri#en', 'https://resource.example.com')],
            'invalid language tag' => [static fn (ProtectedResourceMetadata $m): ProtectedResourceMetadata => $m->setAdditionalMember('resource_name#', 'Name')],
            'localized value of wrong type' => [static fn (ProtectedResourceMetadata $m): ProtectedResourceMetadata => $m->setAdditionalMember('resource_name#en', ['Name'])],
            'localized invalid URL' => [static fn (ProtectedResourceMetadata $m): ProtectedResourceMetadata => $m->setAdditionalMember('resource_tos_uri#en', 'tos')],
            'signed metadata' => [static fn (ProtectedResourceMetadata $m): ProtectedResourceMetadata => $m->setAdditionalMember('signed_metadata', 'a.b.c')],
            'localized signed metadata' => [static fn (ProtectedResourceMetadata $m): ProtectedResourceMetadata => $m->setAdditionalMember('signed_metadata#en', 'a.b.c')],
            'empty parameter name' => [static fn (ProtectedResourceMetadata $m): ProtectedResourceMetadata => $m->setAdditionalMember('', 'a')],
            'only a language tag' => [static fn (ProtectedResourceMetadata $m): ProtectedResourceMetadata => $m->setAdditionalMember('#en', 'a')],
            'value that is not JSON' => [static fn (ProtectedResourceMetadata $m): ProtectedResourceMetadata => $m->setAdditionalMember('a', "\xFF")],
        ];
    }
}
