<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy\_dto;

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
use function round;

/**
 * A piece the search considers for a string, with what explains it and
 * what it costs: its bits, and the characters it covers. A piece of b
 * bits stands for 2^b guesses. Only the properties of its kind are filled
 * in; the others keep their defaults.
 * It holds characters of the password (its text, the word it was read
 * as), so it stays inside the search and is never returned: what a
 * measurement returns is a MeasuredPiece, which holds none.
 *
 * @internal
 */
final readonly class CandidatePiece
{
    /**
     * @param int $begin Where the piece begins, counting characters from 0; a piece of the passphrase recipe covers the whole string.
     * @param int $end Where the piece ends, the first character after it.
     * @param ?string $text The characters of the piece as typed; null only inside the search, until it is filled in.
     * @param float $bits What the piece costs an attacker, in bits.
     * @param bool $priceIncludesJunction Whether the price was measured where the piece stands, so it already includes what joining it to the piece before costs.
     * @param ?PiecePlace $place A symbol or number priced by where it stands: at the start, at the end, or between other pieces.
     * @param ?string $readAs What the attacker tries for the piece: the listed word, the leaked password's form, the context word.
     * @param ?int $rank A word's place in its order, or a leaked password's guesses.
     * @param float $rankBits A word's own cost, log2 of its place, before capitals, look-alikes and slips.
     * @param ?WordCostSource $costSource Which order gives a word its cost.
     * @param ?CapitalPattern $capitals A word's capitals.
     * @param float $capitalBits What a word's capitals cost, to two decimals.
     * @param int $lookAlikes How many look-alikes were read back as letters.
     * @param float $lookAlikeBits What the look-alikes cost, to two decimals.
     * @param bool $reversed Whether a word is read backwards.
     * @param ?SpellingSlip $slip The slip that turns a listed word into what was typed.
     * @param float $slipBits What the slip costs.
     * @param ?KnownPasswordForm $knownPasswordForm Which form of the piece is a leaked password.
     * @param float $formBits What turning the piece into that form costs, to two decimals.
     * @param ?DateFormat $dateFormat How a date's digits read.
     * @param int $keyboardTurns How often a keyboard walk changes direction.
     * @param int $sequenceStep A sequence's step from one character to the next, such as 1 for "abc" or -2 for "864".
     * @param int $words How many words a sequence of words has.
     * @param ?string $repeatedBlock The block a repeat types again.
     * @param float $repeatTimes How many times the block is typed (to one decimal for a whole string that ends in part of it).
     * @param float $blockBits What the block costs once, to two decimals.
     * @param ?CharacterModel $characterModel The model that priced characters nothing else explains.
     * @param ?BruteForceAlphabet $alphabet The first alphabet that has all of those characters.
     * @param float $bitsPerCharacter What each of those characters costs, to two decimals.
     * @param bool $repeatsSeparator A symbol used again as a separator, which costs nothing.
     * @param int $passphraseListSize How many words the passphrase list has.
     * @param ?PassphraseCapitals $passphraseCapitals How a passphrase's words are capitalized.
     * @param bool $inSequenceVocabulary A word read forwards that is one of the words whose pairs the word-pair file holds.
     * @param list<int> $wordBegins Where each word of a sequence of words begins.
     */
    public function __construct(
        public int $begin,
        public int $end,
        public PieceKind $kind,
        #[SensitiveParameter] public ?string $text,
        public float $bits,
        public bool $priceIncludesJunction = false,
        public ?PiecePlace $place = null,
        #[SensitiveParameter] public ?string $readAs = null,
        public ?int $rank = null,
        public float $rankBits = 0.0,
        public ?WordCostSource $costSource = null,
        public ?CapitalPattern $capitals = null,
        public float $capitalBits = 0.0,
        public int $lookAlikes = 0,
        public float $lookAlikeBits = 0.0,
        public bool $reversed = false,
        public ?SpellingSlip $slip = null,
        public float $slipBits = 0.0,
        public ?KnownPasswordForm $knownPasswordForm = null,
        public float $formBits = 0.0,
        public ?DateFormat $dateFormat = null,
        public int $keyboardTurns = 0,
        public int $sequenceStep = 0,
        public int $words = 0,
        #[SensitiveParameter] public ?string $repeatedBlock = null,
        public float $repeatTimes = 0.0,
        public float $blockBits = 0.0,
        public ?CharacterModel $characterModel = null,
        public ?BruteForceAlphabet $alphabet = null,
        public float $bitsPerCharacter = 0.0,
        public bool $repeatsSeparator = false,
        public int $passphraseListSize = 0,
        public ?PassphraseCapitals $passphraseCapitals = null,
        public bool $inSequenceVocabulary = false,
        public array $wordBegins = [],
    ) {}

    /**
     * The same piece priced where it stands: a symbol, or a number of up
     * to four digits, at the start, at the end or between other pieces.
     */
    public function pricedWhereItStands(
        PieceKind $kind,
        #[SensitiveParameter] string $text,
        float $bits,
        PiecePlace $place,
    ): self {
        return clone($this, [
            'kind' => $kind,
            'text' => $text,
            'bits' => $bits,
            'priceIncludesJunction' => true,
            'place' => $place,
            'alphabet' => null,
            'characterModel' => null,
        ]);
    }

    /** The same symbol used again as a separator, which costs nothing. */
    public function asRepeatedSeparator(): self
    {
        return clone($this, [
            'bits' => 0.0,
            'repeatsSeparator' => true,
            'place' => null,
        ]);
    }

    /** The same piece with its text, and for characters what each costs, filled in at the end of the search. */
    public function finished(#[SensitiveParameter] string $text): self
    {
        $bitsPerCharacter = $this->kind === PieceKind::CHARACTERS
            ? round(
                num: $this->bits / ($this->end - $this->begin),
                precision: 2,
            ) : $this->bitsPerCharacter;
        return clone($this, [
            'text' => $text,
            'bitsPerCharacter' => $bitsPerCharacter,
        ]);
    }

    /** Whether the piece reads as a word, so that a word right after it pays what joining two words costs. */
    public function isWordLike(): bool
    {
        return match ($this->kind) {
            PieceKind::WORD,
            PieceKind::NAME,
            PieceKind::KNOWN_PASSWORD,
            PieceKind::CONTEXT_WORD,
            PieceKind::WORD_SEQUENCE,
            PieceKind::WORD_WITH_AFFIX,
            PieceKind::WORD_IN_OTHER_SCRIPT,
                => true,
            PieceKind::CHARACTERS => $this->alphabet !== null
                && $this->alphabet->isLettersOnly(),
            default => false,
        };
    }
}
