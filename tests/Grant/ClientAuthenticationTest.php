<?php

declare(strict_types=1);

namespace LeagueTests\Grant;

use DateInterval;
use Laminas\Diactoros\Response;
use Laminas\Diactoros\ServerRequest;
use League\OAuth2\Server\Entities\ClientEntityInterface;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\Grant\AbstractGrant;
use League\OAuth2\Server\Grant\AuthCodeGrant;
use League\OAuth2\Server\Grant\ClientCredentialsGrant;
use League\OAuth2\Server\Grant\DeviceCodeGrant;
use League\OAuth2\Server\Grant\PasswordGrant;
use League\OAuth2\Server\Grant\RefreshTokenGrant;
use League\OAuth2\Server\Repositories\AuthCodeRepositoryInterface;
use League\OAuth2\Server\Repositories\ClientRepositoryInterface;
use League\OAuth2\Server\Repositories\DeviceCodeRepositoryInterface;
use League\OAuth2\Server\Repositories\RefreshTokenRepositoryInterface;
use League\OAuth2\Server\Repositories\UserRepositoryInterface;
use League\OAuth2\Server\RequestEvent;
use LeagueTests\Stubs\ClientEntity;
use LeagueTests\Stubs\StubResponseType;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use ReflectionMethod;

use function base64_encode;
use function in_array;

class ClientAuthenticationTest extends TestCase
{
    private const BODY_CREDENTIALS = ['client_id' => 'confidential', 'client_secret' => 'secret'];

    /**
     * @return array<string, array{?string, mixed, string}>
     */
    public static function acceptedProvider(): array
    {
        return [
            'secret in the body'                   => [null, self::BODY_CREDENTIALS, 'confidential'],
            'empty header'                         => ['', self::BODY_CREDENTIALS, 'confidential'],
            'Basic'                                => [self::basic('confidential', 'secret'), [], 'confidential'],
            'Basic without parsed body'            => [self::basic('confidential', 'secret'), null, 'confidential'],
            // Many clients send the client_id in addition to the header. It is not a second authentication.
            'Basic, same client_id'                => [self::basic('confidential', 'secret'), ['client_id' => 'confidential'], 'confidential'],
            'Basic, client_id and empty secret'    => [self::basic('confidential', 'secret'), ['client_id' => 'confidential', 'client_secret' => ''], 'confidential'],
            'Basic, empty client_id'               => [self::basic('confidential', 'secret'), ['client_id' => ''], 'confidential'],
            // RFC 6749, section 2.3.1: the user name is form-encoded
            'Basic, encoded user name, client_id'  => [self::basic('a%40b+c', 'secret'), ['client_id' => 'a@b c'], 'a@b c'],
            'Basic, blanks around the password'    => [self::basic('confidential', ' secret '), [], 'confidential'],
            'Basic, percent sign, client_id'       => [self::basic('a%40b', 'secret'), ['client_id' => 'a%40b'], 'a%40b'],
            // Authorization is not about the client here, e.g. it was added by a gateway
            'other scheme, secret in the body'     => ['Bearer token', self::BODY_CREDENTIALS, 'confidential'],
            'public client, same Basic user name'  => [self::basic('public', ''), ['client_id' => 'public'], 'public'],
            'public client'                        => [null, ['client_id' => 'public'], 'public'],
            'public client, empty secret'          => [null, ['client_id' => 'public', 'client_secret' => ''], 'public'],
            'public client, Basic, empty password' => [self::basic('public', ''), [], 'public'],
        ];
    }

    #[DataProvider('acceptedProvider')]
    public function testAccepted(?string $header, mixed $body, string $expectedClient): void
    {
        [$client, $exception, $events] = $this->authenticate($header, $body);

        self::assertNull($exception);
        self::assertSame($expectedClient, $client?->getIdentifier());
        self::assertSame(0, $events);
    }

    /**
     * @return array<string, array{string|string[]|null, mixed, ?string}>
     */
    public static function failedProvider(): array
    {
        return [
            'no secret'                            => [null, ['client_id' => 'confidential'], null],
            'empty secret'                         => [null, ['client_id' => 'confidential', 'client_secret' => ''], null],
            'blank secret'                         => [null, ['client_id' => 'confidential', 'client_secret' => '  '], null],
            'false as secret'                      => [null, ['client_id' => 'confidential', 'client_secret' => false], null],
            'null as secret'                       => [null, ['client_id' => 'confidential', 'client_secret' => null], null],
            'empty header, no secret'              => ['', ['client_id' => 'confidential'], null],
            'wrong secret'                         => [null, ['client_id' => 'confidential', 'client_secret' => 'wrong'], null],
            'number as secret'                     => [null, ['client_id' => 'confidential', 'client_secret' => 0], null],
            'unknown client'                       => [null, ['client_id' => 'unknown'], null],
            'Basic, empty password'                => [self::basic('confidential', ''), [], 'Basic realm="OAuth"'],
            'Basic, empty password, client_id'     => [self::basic('confidential', ''), ['client_id' => 'confidential'], 'Basic realm="OAuth"'],
            'Basic, wrong password'                => [self::basic('confidential', 'wrong'), [], 'Basic realm="OAuth"'],
            'Basic, unknown client'                => [self::basic('unknown', 'secret'), [], 'Basic realm="OAuth"'],
            'Basic, empty user name'               => [self::basic('', 'secret'), [], 'Basic realm="OAuth"'],
            'Basic, blank user name'               => [self::basic('  ', 'secret'), [], 'Basic realm="OAuth"'],
            'Basic, empty user name and password'  => [self::basic('', ''), [], 'Basic realm="OAuth"'],
            'Basic without a colon'                => ['Basic ' . base64_encode('confidential'), [], 'Basic realm="OAuth"'],
            'Basic, not base64'                    => ['Basic ||', [], 'Basic realm="OAuth"'],
            'Basic without credentials'            => ['Basic', [], 'Basic realm="OAuth"'],
            // A header that cannot be read must not be ignored in favour of the body
            'Basic, empty user name, body'         => [self::basic('', 'secret'), self::BODY_CREDENTIALS, 'Basic realm="OAuth"'],
            'Basic, blank user name, body'         => [self::basic(' ', 'secret'), self::BODY_CREDENTIALS, 'Basic realm="OAuth"'],
            'Basic, nothing but a colon, body'     => [self::basic('', ''), self::BODY_CREDENTIALS, 'Basic realm="OAuth"'],
            'Basic without a colon, body'          => ['Basic ' . base64_encode('other'), self::BODY_CREDENTIALS, 'Basic realm="OAuth"'],
            'Basic, sloppy base64, body'           => ['Basic ' . base64_encode('other:secret') . '!', self::BODY_CREDENTIALS, 'Basic realm="OAuth"'],
            'Basic, two headers in one, body'      => [self::basic('other', 'a') . ', ' . self::basic('other', 'b'), self::BODY_CREDENTIALS, 'Basic realm="OAuth"'],
            'Basic without credentials, body'      => ['Basic', self::BODY_CREDENTIALS, 'Basic realm="OAuth"'],
            'Basic and a blank, body'              => ['Basic ', self::BODY_CREDENTIALS, 'Basic realm="OAuth"'],
            'Basic and a tab, body'                => ["Basic\t" . base64_encode('other:secret'), self::BODY_CREDENTIALS, 'Basic realm="OAuth"'],
            'Basic in the second header, body'     => [['Bearer token', self::basic('other', 'secret')], self::BODY_CREDENTIALS, 'Bearer realm="OAuth"'],
            'Basic after another scheme, body'     => ['Bearer token, ' . self::basic('other', 'secret'), self::BODY_CREDENTIALS, 'Bearer realm="OAuth"'],
            'two Basic headers'                    => [[self::basic('confidential', 'secret'), self::basic('other', 'secret')], [], 'Basic realm="OAuth"'],
            'Basic, no colon, public client_id'    => ['basic ' . base64_encode('other'), ['client_id' => 'public'], 'Basic realm="OAuth"'],
            'unsupported scheme, no client_id'     => ['Bearer token', [], 'Bearer realm="OAuth"'],
            'unsupported scheme, no client secret' => ['Bearer token', ['client_id' => 'confidential'], 'Bearer realm="OAuth"'],
        ];
    }

    /**
     * @param string|string[]|null $header
     */
    #[DataProvider('failedProvider')]
    public function testFailed(string|array|null $header, mixed $body, ?string $expectedChallenge): void
    {
        [$client, $exception, $events] = $this->authenticate($header, $body);

        self::assertNull($client);
        self::assertSame('invalid_client', $exception?->getErrorType());
        self::assertSame(1, $events);

        $response = $exception->generateHttpResponse(new Response());
        self::assertSame(401, $response->getStatusCode());
        // Browsers show a login prompt for this header, so it must not be sent unless the client used Authorization
        self::assertSame($expectedChallenge !== null, $response->hasHeader('WWW-Authenticate'));
        self::assertSame((string) $expectedChallenge, $response->getHeaderLine('WWW-Authenticate'));
    }

    /**
     * @return array<string, array{?string, mixed, string}>
     */
    public static function invalidRequestProvider(): array
    {
        $twoSecrets = 'Send the client secret in the `Authorization` header or in the request body, not in both';
        $twoClients = 'The `client_id` parameter and the `Authorization` header name different clients';

        return [
            'two secrets, equal'                 => [self::basic('confidential', 'secret'), self::BODY_CREDENTIALS, $twoSecrets],
            'two secrets, wrong in the header'   => [self::basic('confidential', 'wrong'), self::BODY_CREDENTIALS, $twoSecrets],
            'two secrets, wrong in the body'     => [self::basic('confidential', 'secret'), ['client_secret' => 'wrong'], $twoSecrets],
            'two secrets, two clients'           => [self::basic('other', 'secret'), self::BODY_CREDENTIALS, $twoSecrets],
            'two secrets, empty password'        => [self::basic('confidential', ''), self::BODY_CREDENTIALS, $twoSecrets],
            'two secrets, public client'         => [self::basic('public', ''), ['client_id' => 'public', 'client_secret' => 'secret'], $twoSecrets],
            'two clients'                        => [self::basic('other', 'secret'), ['client_id' => 'confidential'], $twoClients],
            'two clients, public one in body'    => [self::basic('confidential', 'secret'), ['client_id' => 'public'], $twoClients],
            'two clients, public one in header'  => [self::basic('public', ''), ['client_id' => 'confidential'], $twoClients],
            'two clients, upper and lower case'  => [self::basic('Confidential', 'secret'), ['client_id' => 'confidential'], $twoClients],
            'two clients, encoded in the body'   => [self::basic('a@b', 'secret'), ['client_id' => 'a%40b'], $twoClients],
            // "a+b" is a client, and the encoded name of the client "a b"
            'two clients, ambiguous user name'   => [self::basic('a+b', 'secret'), ['client_id' => 'a b'], $twoClients],
            'nothing'                     => [null, [], 'Check the `client_id` parameter'],
            'no parsed body'              => [null, null, 'Check the `client_id` parameter'],
            'empty header'                => ['', [], 'Check the `client_id` parameter'],
            'secret without client_id'    => [null, ['client_secret' => 'secret'], 'Check the `client_id` parameter'],
            'array as client_id'          => [null, ['client_id' => ['confidential']], 'Check the `client_id` parameter'],
            'array as client_id, Basic'   => [self::basic('confidential', 'secret'), ['client_id' => ['a']], 'Check the `client_id` parameter'],
            'array as secret'             => [null, ['client_id' => 'confidential', 'client_secret' => ['secret']], 'Check the `client_secret` parameter'],
            'array as secret, Basic'      => [self::basic('confidential', 'secret'), ['client_secret' => ['secret']], 'Check the `client_secret` parameter'],
        ];
    }

    #[DataProvider('invalidRequestProvider')]
    public function testInvalidRequest(?string $header, mixed $body, string $expectedHint): void
    {
        [$client, $exception, $events] = $this->authenticate($header, $body);

        self::assertNull($client);
        self::assertSame('invalid_request', $exception?->getErrorType());
        self::assertSame(400, $exception->getHttpStatusCode());
        self::assertSame($expectedHint, $exception->getHint());
        // Nothing was checked, so this tells nothing about the credentials
        self::assertSame(0, $events);
    }

    public function testEveryGrantReportsMissingSecretOnce(): void
    {
        $refreshTokenRepository = $this->createMock(RefreshTokenRepositoryInterface::class);
        $interval = new DateInterval('PT10M');

        $grants = [
            new AuthCodeGrant($this->createMock(AuthCodeRepositoryInterface::class), $refreshTokenRepository, $interval),
            new ClientCredentialsGrant(),
            new DeviceCodeGrant($this->createMock(DeviceCodeRepositoryInterface::class), $refreshTokenRepository, $interval, 'https://as.example/device'),
            new PasswordGrant($this->createMock(UserRepositoryInterface::class), $refreshTokenRepository),
            new RefreshTokenGrant($refreshTokenRepository),
        ];

        foreach ($grants as $grant) {
            $grant->setClientRepository($this->getClientRepository());
            $events = 0;
            $grant->getEmitter()->subscribeTo(RequestEvent::CLIENT_AUTHENTICATION_FAILED, static function () use (&$events): void {
                ++$events;
            });

            try {
                $grant->respondToAccessTokenRequest(
                    (new ServerRequest())->withParsedBody(['client_id' => 'confidential']),
                    new StubResponseType(),
                    $interval
                );
                self::fail($grant->getIdentifier() . ' accepted a request without a client secret');
            } catch (OAuthServerException $e) {
                self::assertSame('invalid_client', $e->getErrorType(), $grant->getIdentifier());
                self::assertSame(1, $events, $grant->getIdentifier());
            }
        }
    }

    private static function basic(string $userName, string $password): string
    {
        return 'Basic ' . base64_encode($userName . ':' . $password);
    }

    private function getClientRepository(): ClientRepositoryInterface
    {
        $clientRepository = $this->createMock(ClientRepositoryInterface::class);
        $clientRepository->method('getClientEntity')->willReturnCallback(static function (string $identifier): ?ClientEntity {
            if (in_array($identifier, ['', 'unknown', 'a%40b+c'], true)) {
                return null;
            }

            $client = new ClientEntity();
            $client->setIdentifier($identifier);

            if ($identifier !== 'public') {
                $client->setConfidential();
            }

            return $client;
        });
        // Lets in a client without a secret, so that the tests notice if the grant leaves this check to the repository
        $clientRepository->method('validateClient')->willReturnCallback(
            static fn (string $identifier, ?string $secret): bool => in_array($secret, ['secret', '', null], true)
        );

        return $clientRepository;
    }

    /**
     * @param string|string[]|null $header
     *
     * @return array{?ClientEntityInterface, ?OAuthServerException, int} Client, error, number of failure events
     */
    private function authenticate(string|array|null $header, mixed $body): array
    {
        $request = (new ServerRequest())->withParsedBody($body);

        if ($header !== null) {
            $request = $request->withHeader('Authorization', $header);
        }

        $grant = $this->getMockBuilder(AbstractGrant::class)
            ->onlyMethods(['getIdentifier', 'respondToAccessTokenRequest'])
            ->getMock();
        $grant->setClientRepository($this->getClientRepository());

        $events = 0;
        $grant->getEmitter()->subscribeTo(RequestEvent::CLIENT_AUTHENTICATION_FAILED, static function () use (&$events): void {
            ++$events;
        });

        $client = $exception = null;

        try {
            $client = (new ReflectionMethod($grant, 'validateClient'))->getClosure($grant)($request);
        } catch (OAuthServerException $exception) {
            // Checked by the tests
        }

        return [$client, $exception, $events];
    }
}
