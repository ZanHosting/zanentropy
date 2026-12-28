<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy\_enum;

/**
 * What kind of slip turns a listed word into what was typed. The value is how the measured prices name it.
 *
 * @internal
 */
enum SlipKind: string
{
    case LETTER_LEFT_OUT = 'del';
    /** One of a doubled letter left out ("leter"). */
    case DOUBLED_LETTER_LEFT_OUT = 'undouble';
    /** A letter typed twice ("passsword"). */
    case LETTER_TYPED_TWICE = 'double';
    /** A letter the word does not have, put in. */
    case LETTER_PUT_IN = 'ins';
    /** A letter replaced by the key next to it. */
    case NEIGHBORING_KEY = 'near';
    /** A letter replaced by another letter. */
    case OTHER_LETTER = 'sub';
    /** Two neighboring letters swapped. */
    case LETTERS_SWAPPED = 'swap';

    /** Whether the slip adds a letter to the word, so that where it falls is counted after the word's letters. */
    public function addsLetter(): bool
    {
        return (
            $this === self::LETTER_PUT_IN
                || $this
                === self::LETTER_TYPED_TWICE
        );
    }
}
