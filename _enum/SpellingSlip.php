<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy\_enum;

use function strpos;
use function strstr;
use function substr;

/**
 * One slip that turns a listed word into what was typed, with where in
 * the word it falls. Each is priced by how far down the list of leaked
 * passwords that kind of slip moves a word; the value is the key of that
 * price in the pattern prices.
 *
 * @internal
 */
enum SpellingSlip: string
{
    case LETTER_LEFT_OUT_AT_START = 'del:start';
    case LETTER_LEFT_OUT_INSIDE = 'del:mid';
    case LETTER_LEFT_OUT_AT_END = 'del:end';
    /** One of a doubled letter left out ("leter"). */
    case DOUBLED_LETTER_LEFT_OUT_AT_START = 'undouble:start';
    case DOUBLED_LETTER_LEFT_OUT_INSIDE = 'undouble:mid';
    case DOUBLED_LETTER_LEFT_OUT_AT_END = 'undouble:end';
    /** A letter typed twice ("passsword"). */
    case LETTER_TYPED_TWICE_AT_START = 'double:start';
    case LETTER_TYPED_TWICE_INSIDE = 'double:mid';
    case LETTER_TYPED_TWICE_AT_END = 'double:end';
    /** A letter the word does not have, put in. */
    case LETTER_PUT_IN_AT_START = 'ins:start';
    case LETTER_PUT_IN_INSIDE = 'ins:mid';
    case LETTER_PUT_IN_AT_END = 'ins:end';
    /** A letter replaced by the key next to it. */
    case NEIGHBORING_KEY_AT_START = 'near:start';
    case NEIGHBORING_KEY_INSIDE = 'near:mid';
    case NEIGHBORING_KEY_AT_END = 'near:end';
    /** A letter replaced by another letter. */
    case OTHER_LETTER_AT_START = 'sub:start';
    case OTHER_LETTER_INSIDE = 'sub:mid';
    case OTHER_LETTER_AT_END = 'sub:end';
    /** Two neighboring letters swapped. */
    case LETTERS_SWAPPED_AT_START = 'swap:start';
    case LETTERS_SWAPPED_INSIDE = 'swap:mid';
    case LETTERS_SWAPPED_AT_END = 'swap:end';

    /** The slip of `$kind` at `$place`. */
    public static function of(SlipKind $kind, PlaceInWord $place): self
    {
        return self::from(value: "{$kind->value}:{$place->value}");
    }

    public function kind(): SlipKind
    {
        return SlipKind::from(
            value: strstr(
                haystack: $this->value,
                needle: ':',
                before_needle: true,
            ) ?: '',
        );
    }

    public function place(): PlaceInWord
    {
        return PlaceInWord::from(
            value: substr(
                string: $this->value,
                offset: strpos(haystack: $this->value, needle: ':') + 1,
            ),
        );
    }
}
