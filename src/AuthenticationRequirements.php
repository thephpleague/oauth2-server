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

use DateTimeImmutable;
use DateTimeInterface;
use InvalidArgumentException;

use function array_unique;
use function array_values;
use function implode;
use function in_array;

/**
 * What a client or a protected resource asks of the authentication of the
 * user: the `acr_values` and `max_age` parameters.
 *
 * @see https://www.rfc-editor.org/rfc/rfc9470#section-3
 * @see https://www.rfc-editor.org/rfc/rfc9470#section-4
 */
final class AuthenticationRequirements
{
    /**
     * @var list<string>
     */
    private readonly array $acrValues;

    private readonly int $requestedAt;

    /**
     * @param string[]               $acrValues   The acceptable values in order of preference, or none if any will do
     * @param int|null               $maxAge      Seconds since the user last actively authenticated. 0 is a requirement,
     *                                            null is not.
     * @param DateTimeInterface|null $requestedAt When the request was received, the moment `$maxAge` is measured from.
     *                                            Now by default.
     *
     * @throws InvalidArgumentException If nothing is required, or a value is malformed
     */
    public function __construct(
        array $acrValues = [],
        private readonly ?int $maxAge = null,
        ?DateTimeInterface $requestedAt = null
    ) {
        // Requirements that every authentication meets are most likely a mistake
        if ($acrValues === [] && $maxAge === null) {
            throw new InvalidArgumentException('At least one acr value or a maximum age must be required');
        }

        foreach ($acrValues as $acr) {
            if (!AuthenticationContext::isValidAcr($acr)) {
                throw new InvalidArgumentException(
                    'The acr values must be non-empty strings of printable ASCII characters without spaces, quotes and backslashes'
                );
            }
        }

        if ($maxAge !== null && $maxAge < 0) {
            throw new InvalidArgumentException('The maximum age cannot be negative');
        }

        $this->acrValues = array_values(array_unique($acrValues));
        $this->requestedAt = ($requestedAt ?? new DateTimeImmutable())->getTimestamp();
    }

    /**
     * @return list<string> In order of preference. Empty if any will do.
     */
    public function getAcrValues(): array
    {
        return $this->acrValues;
    }

    /**
     * @return int|null Seconds. 0 asks for an authentication after this request, null does not ask for anything.
     */
    public function getMaxAge(): ?int
    {
        return $this->maxAge;
    }

    /**
     * Whether an authentication is good enough. Use it to decide if the user
     * has to authenticate (again).
     *
     * The acr has to be one of the required values. There is no order between
     * acr values that this library could know of, so a "higher" one that is not
     * in the list does not count.
     *
     * The age is measured from the moment the request was received. So time the
     * user needs to log in or to read a consent screen does not count, and a
     * maximum age of 0 is met by an authentication after that moment.
     */
    public function isMetBy(?AuthenticationContext $context): bool
    {
        if ($this->acrValues !== [] && !in_array($context?->getAcr(), $this->acrValues, true)) {
            return false;
        }

        if ($this->maxAge === null) {
            return true;
        }

        $authTime = $context?->getAuthTime();

        return $authTime !== null && $authTime->getTimestamp() >= $this->requestedAt - $this->maxAge;
    }

    /**
     * The parameters of a `WWW-Authenticate` challenge. They do not depend on
     * the authentication scheme, and contain no character that needs escaping
     * in a quoted string.
     *
     * @return array{acr_values?: string, max_age?: string}
     */
    public function toChallengeParameters(): array
    {
        $parameters = [];

        if ($this->acrValues !== []) {
            $parameters['acr_values'] = implode(' ', $this->acrValues);
        }

        if ($this->maxAge !== null) {
            $parameters['max_age'] = (string) $this->maxAge;
        }

        return $parameters;
    }
}
