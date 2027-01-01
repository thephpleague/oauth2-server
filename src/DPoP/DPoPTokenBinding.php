<?php

/**
 * @author      Alex Bilbie <hello@alexbilbie.com>
 * @copyright   Copyright (c) Alex Bilbie
 * @license     http://mit-license.org/
 *
 * @link        https://github.com/thephpleague/oauth2-server
 */

declare(strict_types=1);

namespace League\OAuth2\Server\DPoP;

use League\OAuth2\Server\Exception\OAuthServerException;
use LogicException;
use Psr\Http\Message\ServerRequestInterface;
use stdClass;

use function array_diff;
use function array_key_exists;
use function array_keys;
use function hash_equals;
use function is_array;
use function is_string;

/**
 * Enforces that an access token is used with the DPoP key it is bound to, and only then.
 *
 * Whoever validates access tokens has to call {@see check()} with the `cnf` of the token. This way a bound token is
 * rejected by every resource server that does not check DPoP proofs, instead of being accepted as a Bearer token.
 *
 * @see https://www.rfc-editor.org/rfc/rfc9449#section-7
 */
final class DPoPTokenBinding
{
    private bool $checked = false;

    /**
     * @param string|null $provenKeyThumbprint The key of the DPoP proof in the request. Null if the access token was
     *                                         not sent with the DPoP scheme
     */
    public function __construct(private readonly ?string $provenKeyThumbprint)
    {
    }

    /**
     * Check the binding of an access token against the request it was sent with.
     *
     * @param ServerRequestInterface $request      The request passed to AuthorizationValidatorInterface
     * @param mixed                  $confirmation The `cnf` claim of the JWT, or the `cnf` member of the introspection
     *                                             response. Null if there is none
     * @param list<string>           $otherMethods The members of `cnf` that the caller checks itself, for example
     *                                             `x5t#S256` for mutual TLS. Any other member means that the token is
     *                                             bound to something that nobody checks, so it is rejected
     *
     * @throws OAuthServerException
     */
    public static function check(ServerRequestInterface $request, mixed $confirmation, array $otherMethods = []): void
    {
        $binding = $request->getAttribute(self::class);

        ($binding instanceof self ? $binding : new self(null))->verify($confirmation, $otherMethods);
    }

    /**
     * @throws LogicException If the access token was accepted without a check
     */
    public function assertChecked(): void
    {
        if ($this->checked === false) {
            throw new LogicException(
                'The authorization validator must call ' . self::class . '::check() to support DPoP'
            );
        }
    }

    /**
     * @param list<string> $otherMethods
     *
     * @throws OAuthServerException
     */
    private function verify(mixed $confirmation, array $otherMethods): void
    {
        $confirmation = $confirmation instanceof stdClass ? (array) $confirmation : $confirmation ?? [];

        if (!is_array($confirmation) || array_diff(array_keys($confirmation), ['jkt', ...$otherMethods]) !== []) {
            throw OAuthServerException::accessDenied('Access token is bound in a way that is not supported');
        }

        if (!array_key_exists('jkt', $confirmation)) {
            if ($this->provenKeyThumbprint !== null) {
                throw OAuthServerException::accessDenied('Access token is not bound to a DPoP key');
            }
        } elseif ($this->provenKeyThumbprint === null) {
            throw OAuthServerException::accessDenied('Access token is bound to a DPoP key and needs a DPoP proof');
        } elseif (!is_string($confirmation['jkt']) || !hash_equals($confirmation['jkt'], $this->provenKeyThumbprint)) {
            throw OAuthServerException::accessDenied('Access token is bound to another DPoP key');
        }

        $this->checked = true;
    }
}
