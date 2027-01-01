<?php

/**
 * @author      Alex Bilbie <hello@alexbilbie.com>
 * @copyright   Copyright (c) Alex Bilbie
 * @license     http://mit-license.org/
 *
 * @link        https://github.com/thephpleague/oauth2-server
 */

declare(strict_types=1);

namespace League\OAuth2\Server\Entities\Traits;

use DateTimeImmutable;
use Lcobucci\JWT\Builder;
use Lcobucci\JWT\Encoding\CannotEncodeContent;
use Lcobucci\JWT\Encoding\ChainedFormatter;
use Lcobucci\JWT\Encoding\JoseEncoder;
use Lcobucci\JWT\Signer\Key\InMemory;
use Lcobucci\JWT\Signer\Rsa\Sha256;
use Lcobucci\JWT\Token\Builder as TokenBuilder;
use Lcobucci\JWT\Token\RegisteredClaims;
use League\OAuth2\Server\CryptKeyInterface;
use League\OAuth2\Server\Entities\ClientEntityInterface;
use League\OAuth2\Server\Entities\ScopeEntityInterface;
use LogicException;
use RuntimeException;
use SensitiveParameter;

use function array_unique;
use function array_values;
use function implode;
use function in_array;
use function preg_match;
use function sprintf;

/**
 * Issues access tokens in the format of RFC 9068 (JWT Profile for OAuth 2.0
 * Access Tokens). Use it INSTEAD of AccessTokenTrait, and set the issuer and
 * the default audience in AccessTokenRepositoryInterface::getNewToken().
 *
 * The entity should implement SelfCheckingAccessTokenInterface, whose method is
 * in this trait. Then a missing issuer or audience, or a value that is not
 * allowed, is noticed before old tokens are revoked and new ones stored.
 *
 * Resource servers must validate these tokens with JwtProfileTokenValidator.
 * BearerTokenValidator does not know this format: it accepts the signature, but
 * reports the audience as the client ID and does not see the scopes.
 */
trait JwtProfileAccessTokenTrait
{
    private CryptKeyInterface $privateKey;

    private ?string $issuer = null;

    /**
     * @var string[]
     */
    private array $defaultAudience = [];

    private ?string $keyId = null;

    /**
     * Set the private key used to sign this access token. It must be an RSA key.
     */
    public function setPrivateKey(
        #[SensitiveParameter]
        CryptKeyInterface $privateKey
    ): void {
        $this->privateKey = $privateKey;
    }

    /**
     * Set the issuer identifier of the authorization server (the "iss" claim).
     */
    public function setIssuer(string $issuer): void
    {
        $this->issuer = $issuer;
    }

    /**
     * Set the resource indicator(s) used as the "aud" claim when the request
     * did not ask for a specific resource (RFC 9068, section 3).
     */
    public function setDefaultAudience(string ...$audience): void
    {
        $this->defaultAudience = $audience;
    }

    /**
     * Set the optional "kid" header, which tells resource servers that know
     * more than one key which of them to use.
     */
    public function setKeyId(?string $keyId): void
    {
        $this->keyId = $keyId;
    }

    /**
     * Get the resource indicators of the resource servers this token is for.
     *
     * Override this method to derive the audience from the client and the
     * scopes. The request is not known here.
     *
     * @return string[]
     */
    public function getAudience(): array
    {
        return $this->defaultAudience;
    }

    /**
     * Check everything that toString() needs, except that the key can sign.
     *
     * @throws LogicException If the issuer or the audience is not configured, or a claim is not allowed
     */
    public function assertCanBeIssued(): void
    {
        $this->getPrivateKeyContents();
        $this->createBuilder();

        try {
            (new JoseEncoder())->jsonEncode($this->getExtraClaims());
        } catch (CannotEncodeContent $exception) {
            throw new LogicException('An extra claim cannot be encoded as JSON', previous: $exception);
        }
    }

    /**
     * Generate a string representation from the access token
     *
     * @throws LogicException If the issuer or the audience is not configured, or a claim is not allowed
     */
    public function toString(): string
    {
        return $this->createBuilder()->getToken(
            new Sha256(),
            InMemory::plainText($this->getPrivateKeyContents(), $this->privateKey->getPassPhrase() ?? '')
        )->toString();
    }

    /**
     * @return non-empty-string
     */
    private function getPrivateKeyContents(): string
    {
        $privateKeyContents = $this->privateKey->getKeyContents();

        if ($privateKeyContents === '') {
            throw new RuntimeException('Private key is empty');
        }

        return $privateKeyContents;
    }

    private function createBuilder(): Builder
    {
        if ($this->issuer === null || $this->issuer === '') {
            throw new LogicException('An issuer must be set to issue an RFC 9068 access token');
        }

        // Dates as whole seconds, the form of NumericDate every JWT library reads
        $builder = TokenBuilder::new(new JoseEncoder(), ChainedFormatter::withUnixTimestampDates())
            ->withHeader('typ', 'at+jwt')
            ->issuedBy($this->issuer)
            ->permittedFor(...$this->getValidatedAudience())
            ->relatedTo($this->getSubjectIdentifier())
            ->identifiedBy($this->getIdentifier())
            ->issuedAt(new DateTimeImmutable())
            ->expiresAt($this->getExpiryDateTime())
            ->withClaim('client_id', $this->getClient()->getIdentifier());

        if ($this->keyId !== null) {
            $builder = $builder->withHeader('kid', $this->keyId);
        }

        $scope = $this->getScopeClaim();

        if ($scope !== '') {
            $builder = $builder->withClaim('scope', $scope);
        }

        foreach ($this->getExtraClaims() as $name => $value) {
            if (in_array($name, [...RegisteredClaims::ALL, 'client_id', 'scope'], true)) {
                throw new LogicException(sprintf('The "%s" claim cannot be set as an extra claim', $name));
            }

            $builder = $builder->withClaim($name, $value);
        }

        return $builder;
    }

    abstract public function getClient(): ClientEntityInterface;

    abstract public function getExpiryDateTime(): DateTimeImmutable;

    /**
     * @return non-empty-string|null
     */
    abstract public function getUserIdentifier(): string|null;

    /**
     * @return ScopeEntityInterface[]
     */
    abstract public function getScopes(): array;

    /**
     * @return non-empty-string
     */
    abstract public function getIdentifier(): string;

    /**
     * Get the "sub" claim: the user, or the client if no user is involved
     * (RFC 9068, section 2.2).
     *
     * A resource server cannot tell the two apart by "sub" alone. Make sure a
     * client identifier can never equal a user identifier, in particular if
     * clients can choose theirs, or override this method to keep them distinct
     * (RFC 9068, section 5).
     *
     * @return non-empty-string
     */
    protected function getSubjectIdentifier(): string
    {
        return $this->getUserIdentifier() ?? $this->getClient()->getIdentifier();
    }

    /**
     * Get additional claims, such as "auth_time", "acr", "amr" or "roles"
     * (RFC 9068, sections 2.2.1 to 2.2.3). Clients can read them.
     *
     * The registered JWT claims, "client_id" and "scope" are refused. This may
     * be called more than once for a token.
     *
     * @return array<non-empty-string, mixed>
     */
    protected function getExtraClaims(): array
    {
        return [];
    }

    /**
     * @return list<non-empty-string>
     */
    private function getValidatedAudience(): array
    {
        $audience = [];

        foreach ($this->getAudience() as $resource) {
            if ($resource === '') {
                throw new LogicException('The audience of an RFC 9068 access token cannot contain an empty value');
            }

            $audience[] = $resource;
        }

        // Never fall back to the client ID: it does not identify a resource server
        if ($audience === []) {
            throw new LogicException('An audience must be set to issue an RFC 9068 access token');
        }

        return array_values(array_unique($audience));
    }

    /**
     * Get the scopes as a space-separated string (RFC 8693, section 4.2).
     */
    private function getScopeClaim(): string
    {
        $scopes = [];

        foreach ($this->getScopes() as $scope) {
            $identifier = $scope->getIdentifier();

            // RFC 6749, section 3.3. A space would turn one scope into several.
            if (preg_match('/^[\x21\x23-\x5B\x5D-\x7E]+$/D', $identifier) !== 1) {
                throw new LogicException('A scope identifier contains characters that are not allowed in a scope');
            }

            $scopes[] = $identifier;
        }

        return implode(' ', $scopes);
    }
}
