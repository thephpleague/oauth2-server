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

use InvalidArgumentException;
use League\OAuth2\Server\Metadata\ParameterValidator;
use LogicException;

use function addcslashes;
use function implode;
use function preg_match;

/**
 * The `WWW-Authenticate: Bearer` challenge of a resource server.
 *
 * @see https://www.rfc-editor.org/rfc/rfc6750#section-3
 * @see https://www.rfc-editor.org/rfc/rfc9728#section-5.1
 */
final class BearerChallenge
{
    /**
     * @var list<string>
     */
    private readonly array $scopes;

    /**
     * @param string|null  $realm               Printable ASCII, escaped when needed
     * @param string|null  $resourceMetadataUrl The https URL of the protected resource metadata, see
     *                                          {@see Metadata\ProtectedResourceMetadata::getWellKnownUrl()}
     * @param list<string> $scopes              The scopes needed to access the resource
     *
     * @throws InvalidArgumentException
     */
    public function __construct(
        private readonly ?string $realm = null,
        private readonly ?string $resourceMetadataUrl = null,
        array $scopes = []
    ) {
        if ($realm !== null && preg_match('/\A[\x20-\x7E]+\z/', $realm) !== 1) {
            throw new InvalidArgumentException('The realm must be a non-empty string of printable ASCII characters');
        }

        if ($resourceMetadataUrl !== null) {
            ParameterValidator::httpsUrl('resource_metadata', $resourceMetadataUrl);
        }

        $this->scopes = ParameterValidator::scopes('scope', $scopes);
    }

    /**
     * Whether a value may be used as `error` or `error_description` (RFC 6750,
     * section 3). The grammar has no room for quotes, backslashes, control
     * characters and non-ASCII characters, not even when escaped.
     */
    public static function isValidErrorText(string $value): bool
    {
        return preg_match('/\A[\x20-\x21\x23-\x5B\x5D-\x7E]+\z/', $value) === 1;
    }

    public function isEmpty(): bool
    {
        return $this->realm === null && $this->resourceMetadataUrl === null && $this->scopes === [];
    }

    /**
     * Returns a challenge that takes every parameter this one lacks from the
     * given challenge.
     */
    public function withDefaults(self $defaults): self
    {
        return new self(
            $this->realm ?? $defaults->realm,
            $this->resourceMetadataUrl ?? $defaults->resourceMetadataUrl,
            $this->scopes === [] ? $defaults->scopes : $this->scopes
        );
    }

    /**
     * Returns the value of the `WWW-Authenticate` header.
     *
     * Do not pass an error when the request lacked authentication information
     * (RFC 6750, section 3.1).
     *
     * @throws InvalidArgumentException If the error or its description contains characters that are not allowed
     * @throws LogicException           If there is no parameter at all, which RFC 6750 section 3 does not allow
     */
    public function toHeaderValue(?string $error = null, ?string $errorDescription = null): string
    {
        foreach ([$error, $errorDescription] as $errorText) {
            if ($errorText !== null && !self::isValidErrorText($errorText)) {
                throw new InvalidArgumentException(
                    'The error and its description must only contain characters allowed by RFC 6750, section 3'
                );
            }
        }

        $parameters = [
            'realm' => $this->realm,
            'error' => $error,
            'error_description' => $errorDescription,
            'scope' => $this->scopes === [] ? null : implode(' ', $this->scopes),
            'resource_metadata' => $this->resourceMetadataUrl,
        ];

        $pairs = [];

        foreach ($parameters as $name => $value) {
            if ($value !== null) {
                // quoted-string, RFC 9110, section 5.6.4. Control characters
                // have been rejected, so only these two need a quoted-pair.
                $pairs[] = $name . '="' . addcslashes($value, '"\\') . '"';
            }
        }

        if ($pairs === []) {
            throw new LogicException('A Bearer challenge needs at least one parameter');
        }

        return 'Bearer ' . implode(', ', $pairs);
    }
}
