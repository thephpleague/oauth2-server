<?php

declare(strict_types=1);

namespace LeagueTests\Grant;

use DateInterval;
use Defuse\Crypto\Crypto;
use Defuse\Crypto\Key;
use Laminas\Diactoros\Response;
use Laminas\Diactoros\ServerRequest;
use Lcobucci\JWT\Encoding\JoseEncoder;
use Lcobucci\JWT\Token\Parser;
use Lcobucci\JWT\UnencryptedToken;
use League\OAuth2\Server\AuthorizationServer;
use League\OAuth2\Server\Entities\AccessTokenEntityInterface;
use League\OAuth2\Server\Entities\ClientEntityInterface;
use League\OAuth2\Server\Entities\MayActTokenInterface;
use League\OAuth2\Server\Entities\UserEntityInterface;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\Grant\PasswordGrant;
use League\OAuth2\Server\Grant\RefreshTokenGrant;
use League\OAuth2\Server\Grant\TokenExchangeGrant;
use League\OAuth2\Server\Repositories\AccessTokenRepositoryInterface;
use League\OAuth2\Server\Repositories\ClientRepositoryInterface;
use League\OAuth2\Server\Repositories\RefreshTokenRepositoryInterface;
use League\OAuth2\Server\Repositories\ScopeRepositoryInterface;
use League\OAuth2\Server\Repositories\UserRepositoryInterface;
use League\OAuth2\Server\ResponseTypes\BearerTokenResponse;
use League\OAuth2\Server\TokenExchange\IssuedAccessTokenValidator;
use League\OAuth2\Server\TokenExchange\TokenExchangeApproval;
use League\OAuth2\Server\TokenExchange\TokenExchangePolicyInterface;
use League\OAuth2\Server\TokenExchange\TokenExchangeRequest;
use League\OAuth2\Server\TokenExchange\TokenType;
use LeagueTests\Stubs\AccessTokenEntity;
use LeagueTests\Stubs\ClientEntity;
use LeagueTests\Stubs\ExchangedAccessTokenEntity;
use LeagueTests\Stubs\RefreshTokenEntity;
use LeagueTests\Stubs\UserEntity;
use LogicException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

use function in_array;
use function json_decode;
use function json_encode;
use function time;

/**
 * The `may_act` claim of an access token when the token is refreshed
 */
class MayActRefreshTest extends TestCase
{
    private const MAY_ACT = ['client_id' => 'orders', 'sub' => 'orders'];

    /**
     * @var string[]
     */
    private array $revoked = [];

    /**
     * @var class-string<AccessTokenEntityInterface>
     */
    private string $entityClass = ExchangedAccessTokenEntity::class;

    private Key $key;

    protected function setUp(): void
    {
        $this->key = Key::createNewRandomKey();
    }

    /**
     * @param array<array-key, mixed>|null $mayAct What the application sets when the user logs in
     */
    private function createServer(
        ?array $mayAct,
        ?RefreshTokenGrant $refreshTokenGrant = null,
        ?BearerTokenResponse $responseType = null
    ): AuthorizationServer {
        $clients = self::createStub(ClientRepositoryInterface::class);
        $clients->method('validateClient')->willReturn(true);
        $clients->method('getClientEntity')->willReturnCallback(static function (string $identifier): ?ClientEntityInterface {
            if ($identifier === '') {
                return null;
            }

            $client = new ClientEntity();
            $client->setIdentifier($identifier);
            $client->setConfidential();

            return $client;
        });

        $accessTokens = self::createStub(AccessTokenRepositoryInterface::class);
        $accessTokens->method('getNewToken')->willReturnCallback(
            function (ClientEntityInterface $client, array $scopes, ?string $user): AccessTokenEntityInterface {
                $token = new $this->entityClass();
                $token->setClient($client);

                if ($user !== null && $user !== '') {
                    $token->setUserIdentifier($user);
                }

                return $token;
            }
        );
        $accessTokens->method('revokeAccessToken')->willReturnCallback(function (string $identifier): void {
            $this->revoked[] = $identifier;
        });
        $accessTokens->method('isAccessTokenRevoked')->willReturnCallback(
            fn (string $identifier): bool => in_array($identifier, $this->revoked, true)
        );

        $scopes = self::createStub(ScopeRepositoryInterface::class);
        $scopes->method('finalizeScopes')->willReturnArgument(0);

        $user = new UserEntity();
        $user->setIdentifier('alice');
        $users = self::createStub(UserRepositoryInterface::class);
        $users->method('getUserEntityByUserCredentials')->willReturn($user);

        $server = new AuthorizationServer(
            $clients,
            $accessTokens,
            $scopes,
            'file://' . __DIR__ . '/../Stubs/private.key',
            $this->key,
            $responseType
        );

        $login = new class ($users, $this->createRefreshTokenRepository()) extends PasswordGrant {
            /**
             * @var array<array-key, mixed>|null
             */
            public ?array $claim = null;

            protected function prepareAccessToken(AccessTokenEntityInterface $accessToken): void
            {
                parent::prepareAccessToken($accessToken);

                if ($this->claim !== null && $accessToken instanceof MayActTokenInterface) {
                    $accessToken->setMayAct($this->claim);
                }
            }
        };
        $login->claim = $mayAct;

        // Accepts everybody, so only the claim can stop an exchange
        $exchange = new TokenExchangeGrant(new class () implements TokenExchangePolicyInterface {
            public function authorize(TokenExchangeRequest $request): TokenExchangeApproval
            {
                return TokenExchangeApproval::delegation();
            }
        });
        $exchange->enableSubjectTokenType(
            TokenType::ACCESS_TOKEN,
            new IssuedAccessTokenValidator($accessTokens, 'file://' . __DIR__ . '/../Stubs/public.key')
        );

        $server->enableGrantType($login, new DateInterval('PT10M'));
        $server->enableGrantType(
            $refreshTokenGrant ?? new RefreshTokenGrant($this->createRefreshTokenRepository()),
            new DateInterval('PT10M')
        );
        $server->enableGrantType($exchange, new DateInterval('PT5M'));

        return $server;
    }

    private function createRefreshTokenRepository(): RefreshTokenRepositoryInterface
    {
        $repository = self::createStub(RefreshTokenRepositoryInterface::class);
        $repository->method('getNewRefreshToken')->willReturnCallback(static fn () => new RefreshTokenEntity());
        $repository->method('revokeRefreshToken')->willReturnCallback(function (string $identifier): void {
            $this->revoked[] = $identifier;
        });
        $repository->method('isRefreshTokenRevoked')->willReturnCallback(
            fn (string $identifier): bool => in_array($identifier, $this->revoked, true)
        );

        return $repository;
    }

    /**
     * @param array<string, string> $parameters
     *
     * @return array{access_token: non-empty-string, refresh_token: string}
     */
    private function request(AuthorizationServer $server, string $client, array $parameters): array
    {
        $request = (new ServerRequest())->withParsedBody(
            ['client_id' => $client, 'client_secret' => 'secret'] + $parameters
        );

        return json_decode((string) $server->respondToAccessTokenRequest($request, new Response())->getBody(), true);
    }

    /**
     * @return array{access_token: non-empty-string, refresh_token: string}
     */
    private function logIn(AuthorizationServer $server): array
    {
        return $this->request($server, 'shop', ['grant_type' => 'password', 'username' => 'alice', 'password' => 'secret']);
    }

    /**
     * @return array{access_token: non-empty-string, refresh_token: string}
     */
    private function refresh(AuthorizationServer $server, string $refreshToken): array
    {
        return $this->request($server, 'shop', ['grant_type' => 'refresh_token', 'refresh_token' => $refreshToken]);
    }

    /**
     * @param non-empty-string $accessToken
     */
    private function exchange(AuthorizationServer $server, string $client, string $accessToken): void
    {
        $this->request($server, $client, [
            'grant_type' => 'urn:ietf:params:oauth:grant-type:token-exchange',
            'subject_token' => $accessToken,
            'subject_token_type' => TokenType::ACCESS_TOKEN,
        ]);
    }

    /**
     * @param non-empty-string $accessToken
     */
    private static function getMayAct(string $accessToken): mixed
    {
        $token = (new Parser(new JoseEncoder()))->parse($accessToken);
        self::assertInstanceOf(UnencryptedToken::class, $token);

        return $token->claims()->get('may_act');
    }

    /**
     * @param array<string, mixed> $payload
     */
    private function createRefreshToken(array $payload): string
    {
        return Crypto::encrypt((string) json_encode($payload + [
            'client_id' => 'shop',
            'refresh_token_id' => 'old-refresh-token',
            'access_token_id' => 'old-access-token',
            'scopes' => [],
            'user_id' => 'alice',
            'expire_time' => time() + 3600,
        ]), $this->key);
    }

    public function testClaimSurvivesSeveralRefreshes(): void
    {
        $server = $this->createServer(self::MAY_ACT);
        $tokens = $this->logIn($server);

        for ($i = 0; $i < 3; $i++) {
            $tokens = $this->refresh($server, $tokens['refresh_token']);
            self::assertSame(self::MAY_ACT, self::getMayAct($tokens['access_token']));
        }
    }

    public function testOtherClientCannotExchangeTheRefreshedToken(): void
    {
        $server = $this->createServer(['client_id' => 'orders']);
        $tokens = $this->refresh($server, $this->logIn($server)['refresh_token']);

        $this->exchange($server, 'orders', $tokens['access_token']);

        $this->expectException(OAuthServerException::class);
        $this->expectExceptionCode(3);

        $this->exchange($server, 'attacker', $tokens['access_token']);
    }

    /**
     * @return iterable<string, array{array<array-key, mixed>|null}>
     */
    public static function claimProvider(): iterable
    {
        yield 'no claim' => [null];
        yield 'empty claim, which nobody matches' => [[]];
        yield 'nested values' => [['sub' => 'ä/"', 'iss' => 'https://example.com', 'level' => 1.0, 'more' => ['a' => [1, null]]]];
    }

    /**
     * @param array<array-key, mixed>|null $claim
     */
    #[DataProvider('claimProvider')]
    public function testClaimIsTheSameAfterRefresh(?array $claim): void
    {
        $server = $this->createServer($claim);
        $tokens = $this->logIn($server);
        $refreshed = $this->refresh($server, $tokens['refresh_token']);

        self::assertEquals($claim, self::getMayAct($tokens['access_token']));
        self::assertSame(self::getMayAct($tokens['access_token']), self::getMayAct($refreshed['access_token']));
    }

    public function testApplicationCanSetAnotherClaim(): void
    {
        $grant = new class ($this->createRefreshTokenRepository()) extends RefreshTokenGrant {
            protected function prepareAccessToken(AccessTokenEntityInterface $accessToken): void
            {
                parent::prepareAccessToken($accessToken);

                if ($accessToken instanceof MayActTokenInterface) {
                    $accessToken->setMayAct(['client_id' => 'billing']);
                }
            }
        };

        $server = $this->createServer(self::MAY_ACT, $grant);
        $tokens = $this->refresh($server, $this->logIn($server)['refresh_token']);

        self::assertSame(['client_id' => 'billing'], self::getMayAct($tokens['access_token']));
    }

    public function testEntityWithoutSupportDoesNotCostTheOldTokens(): void
    {
        $this->entityClass = AccessTokenEntity::class;
        $server = $this->createServer(null);

        try {
            $this->refresh($server, $this->createRefreshToken(['may_act' => self::MAY_ACT]));
            self::fail('The claim was lost');
        } catch (LogicException $exception) {
            self::assertStringContainsString(MayActTokenInterface::class, $exception->getMessage());
        }

        self::assertSame([], $this->revoked);
    }

    public function testMalformedClaim(): void
    {
        $server = $this->createServer(null);

        try {
            $this->refresh($server, $this->createRefreshToken(['may_act' => 'orders']));
            self::fail('The refresh token was accepted');
        } catch (OAuthServerException $exception) {
            self::assertSame('invalid_grant', $exception->getErrorType());
            self::assertSame('Refresh token malformed', $exception->getHint());
        }

        self::assertSame([], $this->revoked);
    }

    public function testOverrideThatLosesTheClaim(): void
    {
        $grant = new class ($this->createRefreshTokenRepository()) extends RefreshTokenGrant {
            protected function prepareAccessToken(AccessTokenEntityInterface $accessToken): void
            {
            }
        };
        $server = $this->createServer(self::MAY_ACT, $grant);
        $refreshToken = $this->logIn($server)['refresh_token'];

        $this->expectException(LogicException::class);
        $this->expectExceptionMessage('The access token lost the `may_act` claim');

        $this->refresh($server, $refreshToken);
    }

    public function testResponseTypeThatLosesTheClaim(): void
    {
        $responseType = new class () extends BearerTokenResponse {
            protected function encrypt(string $unencryptedData): string
            {
                $payload = (array) json_decode($unencryptedData, true);
                unset($payload['may_act']);

                return parent::encrypt((string) json_encode($payload));
            }
        };
        $server = $this->createServer(self::MAY_ACT, responseType: $responseType);

        $this->expectException(LogicException::class);
        $this->expectExceptionMessage('getRefreshTokenMayAct()');

        $this->logIn($server);
    }
}
