<?php

declare(strict_types=1);

namespace LeagueTests\ResponseTypes;

use DateTimeImmutable;
use Laminas\Diactoros\Response;
use League\OAuth2\Server\ResponseTypes\IntrospectionResponse;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

use function json_decode;

class IntrospectionResponseTest extends TestCase
{
    public function testGenerateHttpResponseForAccessToken(): void
    {
        $responseType = new IntrospectionResponse();
        $responseType->setActive(true);
        $responseType->setTokenType('access_token');
        $responseType->setTokenData([
            'scopes' => ['scope1', 'scope2'],
            'aud' => ['client1'],
            'username' => 'username1',
            'exp' => (new DateTimeImmutable())->setTimestamp(123456),
            'iat' => 111111,
            'nbf' => '654321',
            'sub' => 'user1',
            'iss' => 'https://example.com',
            'jti' => 'token1',
        ]);

        $response = $responseType->generateHttpResponse(new Response());
        $response->getBody()->rewind();

        self::assertEquals(200, $response->getStatusCode());
        self::assertEquals('no-store', $response->getHeader('cache-control')[0]);
        self::assertEquals('application/json; charset=UTF-8', $response->getHeader('content-type')[0]);
        self::assertSame([
            'active' => true,
            'scope' => 'scope1 scope2',
            'client_id' => 'client1',
            'username' => 'username1',
            'token_type' => 'Bearer',
            'exp' => 123456,
            'iat' => 111111,
            'nbf' => 654321,
            'sub' => 'user1',
            'aud' => ['client1'],
            'iss' => 'https://example.com',
            'jti' => 'token1',
        ], json_decode($response->getBody()->getContents(), true));
    }

    public function testGenerateHttpResponseForRefreshToken(): void
    {
        $responseType = new IntrospectionResponse();
        $responseType->setActive(true);
        $responseType->setTokenType('refresh_token');
        $responseType->setTokenData([
            'scopes' => ['scope1', 'scope2'],
            'client_id' => 'client1',
            'expire_time' => (new DateTimeImmutable())->setTimestamp(123456),
            'user_id' => 'user1',
            'refresh_token_id' => 'token1',
        ]);

        $response = $responseType->generateHttpResponse(new Response());
        $response->getBody()->rewind();

        self::assertEquals(200, $response->getStatusCode());
        self::assertEquals('no-store', $response->getHeader('cache-control')[0]);
        self::assertEquals('application/json; charset=UTF-8', $response->getHeader('content-type')[0]);
        self::assertSame([
            'active' => true,
            'scope' => 'scope1 scope2',
            'client_id' => 'client1',
            'exp' => 123456,
            'sub' => 'user1',
            'jti' => 'token1',
        ], json_decode($response->getBody()->getContents(), true));
    }

    /**
     * @param array<non-empty-string, mixed> $tokenData
     * @param array<string, mixed>           $expected
     */
    #[DataProvider('tokenDataProvider')]
    public function testMembersHaveTheTypesOfTheSpecification(string $tokenType, array $tokenData, array $expected): void
    {
        self::assertNotSame('', $tokenType);

        $responseType = new IntrospectionResponse();
        $responseType->setActive(true);
        $responseType->setTokenType($tokenType);
        $responseType->setTokenData($tokenData);

        $response = $responseType->generateHttpResponse(new Response());

        self::assertSame(['active' => true] + $expected, json_decode((string) $response->getBody(), true));
    }

    /**
     * @return array<string, array{string, array<non-empty-string, mixed>, array<string, mixed>}>
     */
    public static function tokenDataProvider(): array
    {
        return [
            'audience string' => [
                'access_token',
                ['aud' => 'client1'],
                ['client_id' => 'client1', 'token_type' => 'Bearer', 'aud' => 'client1'],
            ],
            'audience with gaps stays a list' => [
                'access_token',
                ['client_id' => 'client1', 'aud' => [1 => 'api1', 3 => 'api2']],
                ['client_id' => 'client1', 'token_type' => 'Bearer', 'aud' => ['api1', 'api2']],
            ],
            'dates with a fraction' => [
                'access_token',
                ['exp' => new DateTimeImmutable('@1234.56'), 'iat' => 1200.5, 'nbf' => '1201'],
                ['token_type' => 'Bearer', 'exp' => 1234, 'iat' => 1200, 'nbf' => 1201],
            ],
            'integer subject' => ['access_token', ['sub' => 123], ['token_type' => 'Bearer', 'sub' => '123']],
            'integer user of a refresh token' => ['refresh_token', ['user_id' => 123], ['sub' => '123']],
            'no scopes' => ['access_token', ['scopes' => []], ['token_type' => 'Bearer']],
            'scope string' => [
                'access_token',
                ['scope' => 'scope1 scope2'],
                ['scope' => 'scope1 scope2', 'token_type' => 'Bearer'],
            ],
        ];
    }

    public function testGenerateHttpResponseForInactiveToken(): void
    {
        $responseType = new IntrospectionResponse();
        $responseType->setActive(false);
        $responseType->setTokenType('access_token');
        $responseType->setTokenData([
            'scopes' => ['scope1', 'scope2'],
            'client_id' => 'client1',
        ]);

        $response = $responseType->generateHttpResponse(new Response());
        $response->getBody()->rewind();

        self::assertEquals(200, $response->getStatusCode());
        self::assertEquals('no-store', $response->getHeader('cache-control')[0]);
        self::assertEquals('application/json; charset=UTF-8', $response->getHeader('content-type')[0]);
        self::assertSame([
            'active' => false,
        ], json_decode($response->getBody()->getContents(), true));
    }

    public function testGenerateHttpResponseWithExtraParams(): void
    {
        $responseType = new IntrospectionResponseWithParams();
        $responseType->setActive(true);
        $responseType->setTokenType('access_token');
        $responseType->setTokenData([
            'scopes' => ['scope1', 'scope2'],
            'client_id' => 'client1',
            'jti' => null,
            'extension' => 'extension1',
        ]);

        $response = $responseType->generateHttpResponse(new Response());
        $response->getBody()->rewind();

        self::assertEquals(200, $response->getStatusCode());
        self::assertEquals('no-store', $response->getHeader('cache-control')[0]);
        self::assertEquals('application/json; charset=UTF-8', $response->getHeader('content-type')[0]);
        self::assertSame([
            'active' => true,
            'scope' => 'scope1 scope2',
            'client_id' => 'client1',
            'token_type' => 'Bearer',
            'foo' => 'bar',
            'extended' => 'extension1',
        ], json_decode($response->getBody()->getContents(), true));
    }
}
