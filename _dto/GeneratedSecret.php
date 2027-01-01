<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy\_dto;

use SensitiveParameter;
use ZanHosting\ZanEntropy\_enum\CharacterSet;
use ZanHosting\ZanEntropy\_enum\PassphraseCapitals;
use ZanHosting\ZanEntropy\_enum\SecretKind;

/**
 * A secret the generator made, with its exact bits: log2 of how many
 * secrets its recipe can make, every one equally likely. The recipe's
 * settings are public and add nothing.
 */
final readonly class GeneratedSecret
{
    /**
     * @param string $text The secret.
     * @param float $exactBits log2 of the number of secrets the recipe makes.
     * @param ?CharacterSet $characterSet For a random password, its set.
     * @param int $length For a random password, its characters.
     * @param int $words For a passphrase, its words.
     * @param bool $withNumber For a passphrase, whether one word has a number from 0 to 99.
     * @param ?PassphraseCapitals $capitals For a passphrase, how its words are capitalized.
     * @param int $wordListSize For a passphrase, how many words the list it is drawn from has.
     * @param ?float $measuredBits When it was made for a requirement, what the measure gives it.
     * @param int $draws When it was made for a requirement, how many draws it took for the measure to pass it.
     */
    public function __construct(
        #[SensitiveParameter] public string $text,
        public float $exactBits,
        public SecretKind $kind,
        public ?CharacterSet $characterSet = null,
        public int $length = 0,
        public int $words = 0,
        public bool $withNumber = false,
        public ?PassphraseCapitals $capitals = null,
        public int $wordListSize = 0,
        public ?float $measuredBits = null,
        public int $draws = 1,
    ) {}

    /**
     * The same secret, with what the measure gave it and how many draws it took.
     *
     * @internal
     */
    public function measuredAt(float $bits, int $draws): self
    {
        return clone($this, ['measuredBits' => $bits, 'draws' => $draws]);
    }
}
