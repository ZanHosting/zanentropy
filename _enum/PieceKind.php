<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy\_enum;

/**
 * What explains a piece of a string, the way an attacker who knows that
 * kind of piece would guess it.
 *
 * @internal
 */
enum PieceKind
{
    /** The piece, or the whole string, is in the lists of leaked passwords. */
    case KNOWN_PASSWORD;
    /** A word from the measuring list, perhaps with capitals, look-alikes, a slip or read backwards. */
    case WORD;
    /** A name and no ordinary word, priced as a word is. */
    case NAME;
    /** A word the caller named as one this attacker tries first: the site's name, the person's name. */
    case CONTEXT_WORD;
    /** Digits priced one by one, or by how often people add that value. */
    case NUMBER;
    /** Four digits from 1900 to 2049. */
    case YEAR;
    /** Digits, perhaps with separators, that read as a day, a month and perhaps a year. */
    case DATE;
    /** Keys next to each other on a keyboard ("qwerty", "1qaz"). */
    case KEYBOARD_WALK;
    /** Characters a constant step apart ("abcd", "2468", "zyx"). */
    case SEQUENCE;
    /** Numbers counting up or down one at a time ("123456789101112", "100101102"). */
    case COUNTING;
    /** Words one after another as people put them together ("ilove", "my wife", "roberto-carlos"), priced by what follows what. */
    case WORD_SEQUENCE;
    /** A word with a spelling people put before or after words ("4everpink", "bunnyluv"), priced by how far down the leaked list the spelling moves the word. */
    case WORD_WITH_AFFIX;
    /** Letters of one script other than the Latin ("котик", "كلمةالسر") that no list here reads: priced as a word of that length in a language without a list, since most such passwords are words. */
    case WORD_IN_OTHER_SCRIPT;
    /** A block of characters typed again, priced as the block once. */
    case REPEAT;
    /** One symbol or space. */
    case SYMBOL;
    /** Characters nothing else explains, priced by an alphabet or by how letters follow each other. */
    case CHARACTERS;
    /** Letters written full-width or with accents read back as plain letters, priced by what the leaked list shows it is worth. */
    case LETTERS_FOLDED;
    /** A capital at the start of each word ("PoliceSchool", "CelineJustin"), the string read in lower case and the capitals priced once as the habit the leaked list shows. */
    case CAPITAL_AT_EACH_WORD;
    /** Every look-alike in the string read back as its letter at once, priced as one rule. */
    case LOOK_ALIKES_UNDONE;
    /** A passphrase word from the generator's word list, matched by its recipe. */
    case PASSPHRASE_WORD;
    /** The number 0 to 99 the recipe adds to one of the words. */
    case PASSPHRASE_NUMBER;
    /** The one symbol the recipe joins the words with. */
    case PASSPHRASE_SEPARATOR;
    /** Capitalization style of the recipe's words (public caller setting, adds zero entropy). */
    case PASSPHRASE_CAPITALS;
    /** The guesses an attacker spends first on the recipe's smaller variants (fewer words, no number, no separator). */
    case SMALLER_RECIPES_TRIED_FIRST;
    /** Inside the search only: words drawn from one tier of the list together. */
    case WORDS_FROM_ONE_TIER;
}
