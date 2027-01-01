<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy\_dto;

use JsonSerializable;
use LogicException;
use SensitiveParameter;
use ZanHosting\ZanEntropy\_enum\BruteForceAlphabet;
use ZanHosting\ZanEntropy\_enum\CapitalPattern;
use ZanHosting\ZanEntropy\_enum\CharacterModel;
use ZanHosting\ZanEntropy\_enum\DateFormat;
use ZanHosting\ZanEntropy\_enum\KnownPasswordForm;
use ZanHosting\ZanEntropy\_enum\PassphraseCapitals;
use ZanHosting\ZanEntropy\_enum\PieceKind;
use ZanHosting\ZanEntropy\_enum\PiecePlace;
use ZanHosting\ZanEntropy\_enum\SpellingSlip;
use ZanHosting\ZanEntropy\_enum\WordCostSource;
use function mb_strlen;
use function round;

/**
 * A piece of a measured string and what explains it, without the
 * string: where the piece is, what kind it is and what it costs an
 * attacker. A piece of b bits stands for 2^b guesses.
 * It holds no character of the password, and nothing to look one up by:
 * no text, no listed word it was read as, no rank in a list (a rank names
 * one word or one leaked password). A caller that wants to show a piece
 * cuts it from the string it still holds, in the same request, by its
 * position. The bits are kept to a tenth, which still says how the
 * string is built: like the strength itself, a measurement is derived
 * from a secret and is not logged.
 * Sensitive, as the measurement it belongs to (StrengthMeasurement):
 * encoding it as JSON or serializing it throws, and var_dump() and
 * print_r() show nothing of it.
 *
 * @internal
 */
final readonly class MeasuredPiece implements JsonSerializable
{
    /** How many of the commonest words count as very common. */
    public const int COMMONEST_WORDS = 1000;

    /**
     * @param int $begin Where the piece begins, counting characters from 0.
     * @param int $length How many characters it covers; a piece of the passphrase recipe covers the whole string.
     * @param float $bits What the piece costs an attacker, to a tenth of a bit.
     * @param ?PiecePlace $place A symbol or number priced by where it stands.
     * @param ?WordCostSource $costSource Which order gives a word its cost.
     * @param bool $isAmongCommonestWords Whether a word or name is among the thousand people put in passwords most often.
     * @param ?CapitalPattern $capitals A word's capitals.
     * @param int $lookAlikes How many look-alikes were read back as letters.
     * @param bool $reversed Whether a word is read backwards.
     * @param ?SpellingSlip $slip The slip that turns a listed word into what was typed.
     * @param ?KnownPasswordForm $knownPasswordForm Which form of the piece is a leaked password.
     * @param ?DateFormat $dateFormat How a date's digits read.
     * @param int $keyboardTurns How often a keyboard walk changes direction.
     * @param int $sequenceStep A sequence's step from one character or number to the next.
     * @param int $words How many words a sequence of words has.
     * @param int $repeatedBlockLength How many characters the block a repeat types again has.
     * @param float $repeatTimes How many times the block is typed.
     * @param ?CharacterModel $characterModel The model that priced characters nothing else explains.
     * @param ?BruteForceAlphabet $alphabet The first alphabet that has all of those characters.
     * @param bool $repeatsSeparator A symbol used again as a separator, which costs nothing.
     * @param int $passphraseListSize How many words the passphrase list has.
     * @param ?PassphraseCapitals $passphraseCapitals How a passphrase's words are capitalized.
     */
    public function __construct(
        public int $begin,
        public int $length,
        public PieceKind $kind,
        public float $bits,
        public ?PiecePlace $place = null,
        public ?WordCostSource $costSource = null,
        public bool $isAmongCommonestWords = false,
        public ?CapitalPattern $capitals = null,
        public int $lookAlikes = 0,
        public bool $reversed = false,
        public ?SpellingSlip $slip = null,
        public ?KnownPasswordForm $knownPasswordForm = null,
        public ?DateFormat $dateFormat = null,
        public int $keyboardTurns = 0,
        public int $sequenceStep = 0,
        public int $words = 0,
        public int $repeatedBlockLength = 0,
        public float $repeatTimes = 0.0,
        public ?CharacterModel $characterModel = null,
        public ?BruteForceAlphabet $alphabet = null,
        public bool $repeatsSeparator = false,
        public int $passphraseListSize = 0,
        public ?PassphraseCapitals $passphraseCapitals = null,
    ) {}

    /** The piece without its characters, from what the search found. */
    public static function of(#[SensitiveParameter] CandidatePiece $piece): self
    {
        return new self(
            begin: $piece->begin,
            length: $piece->end - $piece->begin,
            kind: $piece->kind,
            bits: round(num: $piece->bits, precision: 1),
            place: $piece->place,
            costSource: $piece->costSource,
            isAmongCommonestWords: (
                $piece->kind === PieceKind::WORD
                || $piece->kind === PieceKind::NAME
            )
                && $piece->rank !== null
                && $piece->rank <= self::COMMONEST_WORDS,
            capitals: $piece->capitals,
            lookAlikes: $piece->lookAlikes,
            reversed: $piece->reversed,
            slip: $piece->slip,
            knownPasswordForm: $piece->knownPasswordForm,
            dateFormat: $piece->dateFormat,
            keyboardTurns: $piece->keyboardTurns,
            sequenceStep: $piece->sequenceStep,
            words: $piece->words,
            repeatedBlockLength: $piece->repeatedBlock === null
                ? 0
                : mb_strlen(
                    string: $piece->repeatedBlock,
                ),
            repeatTimes: $piece->repeatTimes,
            characterModel: $piece->characterModel,
            alphabet: $piece->alphabet,
            repeatsSeparator: $piece->repeatsSeparator,
            passphraseListSize: $piece->passphraseListSize,
            passphraseCapitals: $piece->passphraseCapitals,
        );
    }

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
