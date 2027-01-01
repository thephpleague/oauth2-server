<?php

/**
 * @author      Alex Bilbie <hello@alexbilbie.com>
 * @copyright   Copyright (c) Alex Bilbie
 * @license     http://mit-license.org/
 *
 * @link        https://github.com/thephpleague/oauth2-server
 */

declare(strict_types=1);

namespace League\OAuth2\Server;

use League\OAuth2\Server\AuthorizationValidators\AuthorizationValidatorInterface;
use League\OAuth2\Server\AuthorizationValidators\BearerTokenValidator;
use League\OAuth2\Server\AuthorizationValidators\DPoPTokenValidator;
use League\OAuth2\Server\DPoP\DPoPChallenge;
use League\OAuth2\Server\DPoP\DPoPProofValidator;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\Repositories\AccessTokenRepositoryInterface;
use Psr\Http\Message\ServerRequestInterface;

class ResourceServer
{
    private CryptKeyInterface $publicKey;

    private ?DPoPProofValidator $dpopProofValidator = null;

    private DPoPChallenge $dpopChallenge;

    private bool $dpopRequired = false;

    public function __construct(
        private AccessTokenRepositoryInterface $accessTokenRepository,
        CryptKeyInterface|string $publicKey,
        private ?AuthorizationValidatorInterface $authorizationValidator = null
    ) {
        if ($publicKey instanceof CryptKeyInterface === false) {
            $publicKey = new CryptKey($publicKey);
        }
        $this->publicKey = $publicKey;
    }

    protected function getAuthorizationValidator(): AuthorizationValidatorInterface
    {
        if ($this->authorizationValidator instanceof AuthorizationValidatorInterface === false) {
            $this->authorizationValidator = new BearerTokenValidator($this->accessTokenRepository);
        }

        if ($this->authorizationValidator instanceof BearerTokenValidator === true) {
            $this->authorizationValidator->setPublicKey($this->publicKey);
        }

        return $this->authorizationValidator;
    }

    /**
     * Determine the access token validity.
     *
     * @throws OAuthServerException
     */
    public function validateAuthenticatedRequest(ServerRequestInterface $request): ServerRequestInterface
    {
        $validator = $this->getAuthorizationValidator();

        if ($this->dpopProofValidator !== null) {
            $validator = new DPoPTokenValidator(
                $validator,
                $this->dpopProofValidator,
                $this->dpopChallenge,
                $this->dpopRequired
            );
        }

        return $validator->validateAuthorization($request);
    }

    /**
     * Accept DPoP-bound access tokens (RFC 9449, section 7) in addition to Bearer tokens. A rejected request then gets
     * a `WWW-Authenticate: DPoP` challenge.
     *
     * Without this call such tokens are rejected, because there is no proof that the client has the key.
     *
     * @param bool $required Whether to reject Bearer tokens
     */
    public function enableDPoP(
        DPoPProofValidator $proofValidator,
        DPoPChallenge $challenge = new DPoPChallenge(),
        bool $required = false
    ): void {
        $this->dpopProofValidator = $proofValidator;
        $this->dpopChallenge = $challenge;
        $this->dpopRequired = $required;
    }
}
