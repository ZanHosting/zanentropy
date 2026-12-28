<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy\_dto;

use JsonSerializable;
use LogicException;
use ZanHosting\ZanEntropy\_enum\DescriptionFamily;
use ZanHosting\ZanEntropy\_enum\PieceCombination;

/**
 * How hard a string is to guess: the bits of its cheapest description,
 * and the pieces of that description, which are the reasons. A string of
 * b bits is reached within 2^b guesses by an attacker who tries cheap
 * descriptions first. The bits belong to the string alone; what they are
 * worth depends on how it is stored and who attacks (StrengthJudge).
 * It holds no character of the string (MeasuredPiece says why).
 * Sensitive: it narrows the password it was taken from. Its pieces'
 * positions, lengths and bits let anyone who holds it cut a five-word
 * passphrase of 88 bits to about 2^32 guesses, and a known password to a
 * handful. It is for the package's own checks and tools
 * (ZanEntropy::measureInDetail()); a caller judging a password uses
 * ZanEntropy::judge(). It is never logged, cached, queued, or forwarded:
 * encoding it as JSON or serializing it throws, and var_dump() and
 * print_r() show nothing of it.
 *
 * @internal
 */
final readonly class StrengthMeasurement implements JsonSerializable
{
    /**
     * @param float $bits The string's strength, to two decimals.
     * @param DescriptionFamily $family Whether a person's pieces or the passphrase recipe described it more cheaply.
     * @param PieceCombination $combination How the pieces were priced together.
     * @param ?float $passphraseRecipeBits What the passphrase recipe gives the string, to two decimals; null when the recipe cannot make it.
     * @param list<MeasuredPiece> $pieces The cheapest description's pieces, in order, without the characters they cover.
     * @param KnownPasswordSource $knownPasswords Which list of leaked passwords was looked in.
     * @param int $characters How many characters the string has.
     * @param int $measuredCharacters How many of them were measured: all of them, or the first StrengthMeasure::LONGEST_MEASURED of a longer string, whose bits are then those of its start alone.
     * @param int $wordsSeen How many words the person sees in the measured part: the parts between its spaces and separators that have two letters or more, or, for a phrase with nothing between its words, the words the passphrase recipe reads. The advice that the same number of words picked at random would pass is given by this count.
     * @param int $mostWordsRead The most words any reading of the measured part finds: its separated parts, its pieces, or the passphrase recipe's words. Never fewer than wordsSeen. The passphrase the advice names never has fewer words than this.
     */
    public function __construct(
        public float $bits,
        public DescriptionFamily $family,
        public PieceCombination $combination,
        public ?float $passphraseRecipeBits,
        public array $pieces,
        public KnownPasswordSource $knownPasswords,
        public int $characters,
        public int $measuredCharacters,
        public int $wordsSeen,
        public int $mostWordsRead,
    ) {}

    /** A measurement is never put into JSON: it narrows the password it was taken from. */
    public function jsonSerialize(): never
    {
        throw new LogicException(
            message: 'ZanEntropy: a detailed measurement narrows the password it was taken from and is never put into JSON',
        );
    }

    /** Refuses serialization, so a measurement can't reach a cache, queue, or file by accident. */
    public function __serialize(): never
    {
        throw new LogicException(
            message: 'ZanEntropy: a detailed measurement narrows the password it was taken from and is never serialized',
        );
    }

    /** @param array<mixed> $data */
    public function __unserialize(array $data): never
    {
        throw new LogicException(
            message: 'ZanEntropy: a detailed measurement is never unserialized',
        );
    }

    /**
     * Returns empty debug info so `var_dump()` and `print_r()` reveal nothing about the measurement.
     *
     * @return array<string, string>
     */
    public function __debugInfo(): array
    {
        return ['sensitive' => 'a detailed measurement of a password, not shown'];
    }
}
