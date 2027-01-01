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

use InvalidArgumentException;

use function addcslashes;
use function implode;
use function in_array;
use function preg_match;

/**
 * The `WWW-Authenticate: DPoP` challenge of a resource server.
 *
 * @see https://www.rfc-editor.org/rfc/rfc9449#section-7.1
 */
final class DPoPChallenge
{
    /**
     * @var list<string>
     */
    private array $algorithms = [];

    private ?string $error = null;

    private ?string $errorDescription = null;

    /**
     * @param string|null              $realm                Printable ASCII, escaped when needed
     * @param list<string>             $scopes               The scopes needed to access the resource
     * @param array<array-key, string> $additionalParameters Other parameters, such as `resource_metadata` of RFC 9728
     *
     * @throws InvalidArgumentException
     */
    public function __construct(
        private readonly ?string $realm = null,
        private readonly array $scopes = [],
        private readonly array $additionalParameters = []
    ) {
        if ($realm !== null) {
            self::assertPrintable('realm', $realm);
        }

        foreach ($scopes as $scope) {
            // RFC 6749, section 3.3
            if (preg_match('/\A[\x21\x23-\x5B\x5D-\x7E]+\z/', $scope) !== 1) {
                throw new InvalidArgumentException('A scope contains characters that are not allowed');
            }
        }

        foreach ($additionalParameters as $name => $value) {
            if (
                preg_match('/\A[a-z][a-z0-9_-]*\z/', (string) $name) !== 1
                || in_array($name, ['realm', 'scope', 'algs', 'error', 'error_description'], true)
            ) {
                throw new InvalidArgumentException('An additional parameter has an invalid or reserved name');
            }

            self::assertPrintable((string) $name, $value);
        }
    }

    /**
     * @param list<string> $algorithms The algorithms that are accepted for DPoP proofs
     */
    public function withAlgorithms(array $algorithms): self
    {
        $challenge = clone $this;
        $challenge->algorithms = $algorithms;

        return $challenge;
    }

    /**
     * Do not add an error if the request lacked authentication information (RFC 6750, section 3.1).
     *
     * A value with characters that RFC 6750, section 3 does not allow is left out, and a description without an error
     * too.
     */
    public function withError(string $error, ?string $description = null): self
    {
        $challenge = clone $this;
        $challenge->error = self::isValidErrorText($error) ? $error : null;
        $challenge->errorDescription = $challenge->error !== null && $description !== null && self::isValidErrorText($description)
            ? $description
            : null;

        return $challenge;
    }

    /**
     * Returns the value of the `WWW-Authenticate` header.
     */
    public function toHeaderValue(): string
    {
        $parameters = [
            'realm' => $this->realm,
            'error' => $this->error,
            'error_description' => $this->errorDescription,
            'scope' => $this->scopes === [] ? null : implode(' ', $this->scopes),
            'algs' => $this->algorithms === [] ? null : implode(' ', $this->algorithms),
            ...$this->additionalParameters,
        ];

        $pairs = [];

        foreach ($parameters as $name => $value) {
            if ($value !== null) {
                // quoted-string, RFC 9110, section 5.6.4. Control characters have been rejected, so only these two
                // need a quoted-pair
                $pairs[] = $name . '="' . addcslashes($value, '"\\') . '"';
            }
        }

        return $pairs === [] ? 'DPoP' : 'DPoP ' . implode(', ', $pairs);
    }

    private static function isValidErrorText(string $value): bool
    {
        return preg_match('/\A[\x20-\x21\x23-\x5B\x5D-\x7E]+\z/', $value) === 1;
    }

    private static function assertPrintable(string $name, string $value): void
    {
        if (preg_match('/\A[\x20-\x7E]+\z/', $value) !== 1) {
            throw new InvalidArgumentException(
                'The ' . $name . ' must be a non-empty string of printable ASCII characters'
            );
        }
    }
}
