<?php

declare(strict_types=1);

namespace LeagueTests\Grant;

use Closure;
use DateInterval;
use Laminas\Diactoros\Response;
use Laminas\Diactoros\ServerRequest;
use League\OAuth2\Server\AuthorizationServer;
use League\OAuth2\Server\Entities\AccessTokenEntityInterface;
use League\OAuth2\Server\Entities\ClientEntityInterface;
use League\OAuth2\Server\Entities\ScopeEntityInterface;
use League\OAuth2\Server\Grant\ClientCredentialsGrant;
use League\OAuth2\Server\Grant\PasswordGrant;
use League\OAuth2\Server\Grant\RefreshTokenGrant;
use League\OAuth2\Server\Repositories\AccessTokenRepositoryInterface;
use League\OAuth2\Server\Repositories\ClientRepositoryInterface;
use League\OAuth2\Server\Repositories\RefreshTokenRepositoryInterface;
use League\OAuth2\Server\Repositories\ScopeRepositoryInterface;
use League\OAuth2\Server\Repositories\UserRepositoryInterface;
use LeagueTests\Stubs\ClientEntity;
use LeagueTests\Stubs\CryptTraitStub;
use LeagueTests\Stubs\JwtProfileAccessTokenEntity;
use LeagueTests\Stubs\RefreshTokenEntity;
use LeagueTests\Stubs\ScopeEntity;
use LeagueTests\Stubs\UserEntity;
use LogicException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

use function array_map;
use function json_decode;
use function json_encode;
use function time;

use const JSON_THROW_ON_ERROR;

/**
 * An access token that cannot be issued must not cost the client its old tokens.
 */
class SelfCheckingAccessTokenTest extends TestCase
{
    /**
     * What was revoked and stored, in this order
     *
     * @var string[]
     */
    private array $changes = [];

    private CryptTraitStub $crypt;

    /**
     * The scopes of every access token that the repository created
     *
     * @var string[][]
     */
    private array $created = [];

    protected function setUp(): void
    {
        $this->crypt = new CryptTraitStub();
    }

    /**
     * @return iterable<string, array{Closure(JwtProfileAccessTokenEntity): mixed}>
     */
    public static function provideMistakes(): iterable
    {
        $scope = new ScopeEntity();
        $scope->setIdentifier('réad');

        yield 'no issuer' => [static fn (JwtProfileAccessTokenEntity $token) => $token->setIssuer('')];
        yield 'no audience' => [static fn (JwtProfileAccessTokenEntity $token) => $token->setDefaultAudience()];
        yield 'invalid scope' => [static fn (JwtProfileAccessTokenEntity $token) => $token->addScope($scope)];
        yield 'reserved claim' => [static fn (JwtProfileAccessTokenEntity $token) => $token->extraClaims = ['iss' => 'x']];
        yield 'invalid claim' => [static fn (JwtProfileAccessTokenEntity $token) => $token->extraClaims = ['x' => "\xFF"]];
    }

    /**
     * @param Closure(JwtProfileAccessTokenEntity): mixed $makeMistake
     */
    #[DataProvider('provideMistakes')]
    public function testNothingIsRevokedOrStored(Closure $makeMistake): void
    {
        $server = $this->createServer($makeMistake);
        $requests = [
            ['grant_type' => 'refresh_token', 'refresh_token' => $this->createRefreshToken()],
            ['grant_type' => 'client_credentials'],
            ['grant_type' => 'password', 'username' => 'u', 'password' => 'p'],
        ];

        foreach ($requests as $body) {
            try {
                $this->requestToken($server, $body);
                self::fail('The token was issued');
            } catch (LogicException) {
                self::assertSame([], $this->changes);
            }
        }
    }

    public function testRefreshWithoutMistake(): void
    {
        $response = $this->requestToken(
            $this->createServer(static fn () => null),
            ['grant_type' => 'refresh_token', 'refresh_token' => $this->createRefreshToken()]
        );

        self::assertArrayHasKey('refresh_token', $response);
        self::assertSame(['revoke old-at', 'revoke old-rt', 'store access token', 'store refresh token'], $this->changes);
    }

    public function testRefreshUsesTheAccessTokenThatWasChecked(): void
    {
        $this->requestToken(
            $this->createServer(static fn () => null),
            ['grant_type' => 'refresh_token', 'refresh_token' => $this->createRefreshToken()]
        );

        self::assertSame([[]], $this->created);
    }

    public function testOverrideOfIssueAccessTokenCanChangeTheScopes(): void
    {
        $refreshTokens = self::createStub(RefreshTokenRepositoryInterface::class);
        $grant = new class ($refreshTokens) extends RefreshTokenGrant {
            /**
             * @param ScopeEntityInterface[] $scopes
             */
            protected function issueAccessToken(
                DateInterval $accessTokenTTL,
                ClientEntityInterface $client,
                ?string $userIdentifier,
                array $scopes = []
            ): AccessTokenEntityInterface {
                $scope = new ScopeEntity();
                $scope->setIdentifier('added');

                return parent::issueAccessToken($accessTokenTTL, $client, $userIdentifier, [$scope]);
            }
        };
        $server = $this->createServer(static fn () => null);
        $server->enableGrantType($grant);

        $this->requestToken($server, ['grant_type' => 'refresh_token', 'refresh_token' => $this->createRefreshToken()]);

        self::assertSame([[], ['added']], $this->created);
    }

    private function createRefreshToken(): string
    {
        return $this->crypt->doEncrypt(json_encode([
            'client_id'        => 'foo',
            'refresh_token_id' => 'old-rt',
            'access_token_id'  => 'old-at',
            'scopes'           => [],
            'user_id'          => '123',
            'expire_time'      => time() + 3600,
        ], JSON_THROW_ON_ERROR));
    }

    /**
     * @param array<string, string> $body
     *
     * @return array<array-key, mixed>
     */
    private function requestToken(AuthorizationServer $server, array $body): array
    {
        $response = $server->respondToAccessTokenRequest(
            (new ServerRequest())->withParsedBody($body + ['client_id' => 'foo', 'client_secret' => 'bar']),
            new Response()
        );

        return (array) json_decode((string) $response->getBody(), true);
    }

    /**
     * @param Closure(JwtProfileAccessTokenEntity): mixed $configure
     */
    private function createServer(Closure $configure): AuthorizationServer
    {
        $client = new ClientEntity();
        $client->setIdentifier('foo');
        $client->setConfidential();

        $clients = self::createStub(ClientRepositoryInterface::class);
        $clients->method('getClientEntity')->willReturn($client);
        $clients->method('validateClient')->willReturn(true);

        $accessTokens = self::createStub(AccessTokenRepositoryInterface::class);
        $accessTokens->method('getNewToken')->willReturnCallback(
            function (ClientEntity $client, array $scopes) use ($configure): AccessTokenEntityInterface {
                $this->created[] = array_map(static fn (ScopeEntity $scope): string => $scope->getIdentifier(), $scopes);
                $accessToken = new JwtProfileAccessTokenEntity();
                $accessToken->setClient($client);
                $accessToken->setIssuer('https://as.example.com/');
                $accessToken->setDefaultAudience('https://api.example.com/');
                $configure($accessToken);

                return $accessToken;
            }
        );
        $accessTokens->method('persistNewAccessToken')->willReturnCallback(function (): void {
            $this->changes[] = 'store access token';
        });
        $accessTokens->method('revokeAccessToken')->willReturnCallback(function (string $id): void {
            $this->changes[] = 'revoke ' . $id;
        });

        $scopes = self::createStub(ScopeRepositoryInterface::class);
        $scopes->method('finalizeScopes')->willReturnArgument(0);

        $refreshTokens = self::createStub(RefreshTokenRepositoryInterface::class);
        $refreshTokens->method('getNewRefreshToken')->willReturnCallback(static fn () => new RefreshTokenEntity());
        $refreshTokens->method('persistNewRefreshToken')->willReturnCallback(function (): void {
            $this->changes[] = 'store refresh token';
        });
        $refreshTokens->method('revokeRefreshToken')->willReturnCallback(function (string $id): void {
            $this->changes[] = 'revoke ' . $id;
        });

        $users = self::createStub(UserRepositoryInterface::class);
        $users->method('getUserEntityByUserCredentials')->willReturn(new UserEntity());

        $key = $this->crypt->getKey();
        self::assertNotNull($key);

        $server = new AuthorizationServer($clients, $accessTokens, $scopes, 'file://' . __DIR__ . '/../Stubs/private.key', $key);
        $server->enableGrantType(new ClientCredentialsGrant(), new DateInterval('PT1H'));
        $server->enableGrantType(new PasswordGrant($users, $refreshTokens));
        $server->enableGrantType(new RefreshTokenGrant($refreshTokens));

        return $server;
    }
}
