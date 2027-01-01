<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy;

use SensitiveParameter;
use ZanHosting\ZanEntropy\_dto\CandidatePiece;
use ZanHosting\ZanEntropy\_enum\DateFormat;
use ZanHosting\ZanEntropy\_enum\KnownPasswordForm;
use ZanHosting\ZanEntropy\_enum\PieceKind;
use function abs;
use function array_reverse;
use function array_slice;
use function count;
use function ctype_digit;
use function implode;
use function in_array;
use function log;
use function max;
use function mb_strtolower;
use function min;
use function ord;
use function preg_match_all;
use function round;
use function str_replace;
use function strlen;
use function substr;
use const PREG_OFFSET_CAPTURE;
use const PREG_SET_ORDER;

/**
 * The pieces of a string that follow a pattern people use: a leaked
 * password, digits and years, dates, keyboard walks and sequences.
 *
 * @internal
 */
final class PatternPieceFinder
{
    /** The longest start or end of a string looked up as a leaked password. */
    private const int LONGEST_KNOWN_PART = 32;
    /** The shortest. */
    private const int SHORTEST_KNOWN_PART = 4;
    /** The longest run of digits priced as one number. */
    private const int LONGEST_NUMBER = 20;
    private const int FIRST_YEAR = 1900;
    private const int LAST_YEAR = 2049;
    /** The years from FIRST_YEAR to LAST_YEAR. */
    private const int YEARS = 150;
    /** The longest keyboard walk. */
    private const int LONGEST_WALK = 32;
    /** Walks were measured up to this many keys and turns; longer ones are priced from the longest class. */
    private const int LONGEST_MEASURED_WALK = 12;
    private const int MOST_MEASURED_TURNS = 2;
    /** The directions a walk can take from a key. */
    private const int DIRECTIONS = 6;
    /**
     * @var array<int, list<array{DateFormat, int, int, int, int}>> How 4, 6 or 8 digits read as a date: each format,
     *     where its month, its day and its year start (-1 for no day or no year), and how many digits its year has.
     */
    private const array DIGIT_DATE_FORMATS = [
        4 => [
            [DateFormat::MONTH_DAY, 0, 2, -1, 0],
            [DateFormat::DAY_MONTH, 2, 0, -1, 0],
            [DateFormat::MONTH_TWO_DIGIT_YEAR, 0, -1, 2, 2],
        ],
        6 => [
            [DateFormat::MONTH_DAY_TWO_DIGIT_YEAR, 0, 2, 4, 2],
            [DateFormat::DAY_MONTH_TWO_DIGIT_YEAR, 2, 0, 4, 2],
            [DateFormat::TWO_DIGIT_YEAR_MONTH_DAY, 2, 4, 0, 2],
            [DateFormat::MONTH_YEAR, 0, -1, 2, 4],
        ],
        8 => [
            [DateFormat::MONTH_DAY_YEAR, 0, 2, 4, 4],
            [DateFormat::DAY_MONTH_YEAR, 2, 0, 4, 4],
            [DateFormat::YEAR_MONTH_DAY, 4, 6, 0, 4],
            [DateFormat::YEAR_DAY_MONTH, 6, 4, 0, 4],
        ],
    ];

    /**
     * The whole string, and each start and end of 4 to 32 characters, as a
     * leaked password: as typed, in lower case, with look-alikes undone,
     * and the whole string read backwards. A start that is a leaked
     * password followed by digits is how "leaked password plus a number"
     * is found. Each costs log2 of its guesses and what reaching its form
     * costs.
     *
     * @param list<string> $characters
     * @param array<int, list<CandidatePiece>> $pieces
     */
    public static function knownPasswords(
        OpenDataFiles $files,
        #[SensitiveParameter] array $characters,
        #[SensitiveParameter] array &$pieces,
    ): void {
        $length = count(value: $characters);
        $spans = [[0, $length]];
        for ($size = self::SHORTEST_KNOWN_PART; $size <= min($length - 1, self::LONGEST_KNOWN_PART); $size++) {
            $spans[] = [0, $size];
            $spans[] = [$length - $size, $length];
        }
        foreach ($spans as [$begin, $end]) {
            $typed = array_slice(
                array: $characters,
                offset: $begin,
                length: $end - $begin,
            );
            $text = implode(separator: '', array: $typed);
            $forms = [[$text, 0.0, KnownPasswordForm::AS_TYPED]];
            [$pattern, $letters, $capitals] =
                CapitalLetters::pattern(
                    characters: $typed,
                );
            $lower = mb_strtolower(string: $text);
            $capitalBits = $lower !== $text
                ? CapitalLetters::bits(
                    pattern: $pattern,
                    letters: $letters,
                    capitals: $capitals,
                ) : 0.0;
            if ($lower !== $text) {
                $forms[] = [
                    $lower,
                    $capitalBits,
                    KnownPasswordForm::IN_LOWER_CASE,
                ];
            }
            [$undone, $readBack, $lookAlikeBits] = LookAlikes::undoneInLowerCase(characters: $typed);
            if ($readBack > 0) {
                $forms[] = [
                    $undone,
                    $lookAlikeBits + $capitalBits,
                    KnownPasswordForm::WITH_LOOK_ALIKES_UNDONE,
                ];
            }
            $separator = self::onlySeparator(characters: $typed);
            if ($separator !== null) {
                $separatorBits = $files->patternPrices->bits(
                    key: PatternPriceFile::PHRASE_SEPARATOR . $separator,
                );
                if ($separatorBits !== null) {
                    $forms[] = [
                        str_replace(
                            search: $separator,
                            replace: '',
                            subject: $lower,
                        ),
                        max(0.0, $separatorBits) + $capitalBits,
                        KnownPasswordForm::WITH_SEPARATORS_REMOVED,
                    ];
                }
            }
            if ($begin === 0 && $end === $length) {
                $forms[] = [
                    implode(separator: '', array: array_reverse(array: $typed)),
                    WordPieceFinder::REVERSED_BITS,
                    KnownPasswordForm::REVERSED,
                ];
            }
            foreach ($forms as [$form, $formBits, $how]) {
                $guesses = $files->knownPasswords->guesses(password: $form);
                if ($guesses === null) {
                    continue;
                }
                $pieces[$end][] = new CandidatePiece(
                    begin: $begin,
                    end: $end,
                    kind: PieceKind::KNOWN_PASSWORD,
                    text: $text,
                    bits: log(num: max(1, $guesses), base: 2) + $formBits,
                    readAs: $form,
                    rank: $guesses,
                    knownPasswordForm: $how,
                    formBits: round(num: $formBits, precision: 2),
                );
            }
        }
    }

    /**
     * The one symbol that separates the words of `$characters`, as in
     * "i love you" or "roberto-carlos": a symbol between letters or digits,
     * never first or last, the only symbol there; null when there is none
     * or more than one kind.
     *
     * @param list<string> $characters
     */
    private static function onlySeparator(#[SensitiveParameter] array $characters): ?string
    {
        $separator = null;
        $last = count(value: $characters) - 1;
        foreach ($characters as $at => $character) {
            $class = CharacterClass::of(character: $character);
            if ($class === CharacterClass::SYMBOL) {
                if (
                    $at === 0
                    || $at === $last
                    || (
                        $separator !== null
                        && $separator !== $character
                    )
                ) {
                    return null;
                }
                $separator = $character;
            } elseif ($class === CharacterClass::OTHER) {
                return null;
            }
        }
        return $separator;
    }

    /**
     * Runs of digits: as a number, each digit one of ten; four of them
     * from 1900 to 2049 as a year; 4, 6 or 8 of them as a date; and digits
     * with separators that read as a date ("11/23/1982").
     *
     * @param list<string> $characters
     * @param array<int, list<CandidatePiece>> $pieces
     */
    public static function numbersAndDates(
        OpenDataFiles $files,
        #[SensitiveParameter] array $characters,
        #[SensitiveParameter] array &$pieces,
    ): void {
        $length = count(value: $characters);
        $isDigit = static fn(int $at): bool => (
            $at < $length
            && strlen(string: $characters[$at]) === 1
            && ctype_digit(text: $characters[$at])
        );
        for ($begin = 0; $begin < $length; $begin++) {
            if (!$isDigit($begin)) {
                continue;
            }
            $number = '';
            for (
                $at = $begin;
                $at < min($length, $begin + self::LONGEST_NUMBER)
                && $isDigit($at);
                $at++
            ) {
                $number .= $characters[$at];
                $digits = $at - $begin + 1;
                $pieces[$at + 1][] = new CandidatePiece(
                    begin: $begin,
                    end: $at + 1,
                    kind: PieceKind::NUMBER,
                    text: $number,
                    bits: $digits * log(num: 10, base: 2),
                );
                $isYear =
                    $digits === 4
                    && (int)$number >= self::FIRST_YEAR
                    && (int)$number <= self::LAST_YEAR;
                if ($isYear) {
                    $pieces[$at + 1][] = new CandidatePiece(
                        begin: $begin,
                        end: $at + 1,
                        kind: PieceKind::YEAR,
                        text: $number,
                        bits: log(num: self::YEARS, base: 2),
                    );
                }
                if (in_array(
                    needle: $digits,
                    haystack: [4, 6, 8],
                    strict: true,
                )) {
                    $date = self::dateOfDigits(files: $files, digits: $number);
                    if ($date !== null) {
                        $pieces[$at + 1][] = new CandidatePiece(
                            begin: $begin,
                            end: $at + 1,
                            kind: PieceKind::DATE,
                            text: $number,
                            bits: $date[1],
                            dateFormat: $date[0],
                        );
                    }
                }
            }
        }
        // Dates with separators: 1 to 4 digits, a separator, 1 or 2 digits, the same separator, 1 to 4 digits.
        $text = implode(separator: '', array: $characters);
        if (strlen(string: $text) !== $length) {
            // Only for plain ASCII strings, where bytes are characters.
            return;
        }
        self::monthsAndYears(files: $files, text: $text, pieces: $pieces);
        $found = preg_match_all(
            pattern: '~(?=((\d{1,4})([/\-._])(\d{1,2})\3(\d{1,4})))~',
            subject: $text,
            matches: $matches,
            flags: PREG_OFFSET_CAPTURE | PREG_SET_ORDER,
        );
        if (!$found) {
            return;
        }
        foreach ($matches as $match) {
            $dateText = $match[1][0];
            $offset = $match[1][1];
            $separator = $match[3][0];
            $first = $match[2][0];
            $middle = $match[4][0];
            $last = $match[5][0];
            $best = null;
            foreach ([
                [DateFormat::MONTH_DAY_YEAR_SEPARATED, $first,  $middle, $last],
                [DateFormat::DAY_MONTH_YEAR_SEPARATED, $middle, $first,  $last],
                [DateFormat::YEAR_MONTH_DAY_SEPARATED, $middle, $last,   $first],
                [DateFormat::YEAR_DAY_MONTH_SEPARATED, $last,   $middle, $first],
            ] as [$order, $month, $day, $year]) {
                if (
                    strlen(string: $year) !== 2
                    && strlen(string: $year) !== 4
                ) {
                    continue;
                }
                if (
                    strlen(string: $year) === 4
                    && (
                        (int)$year < self::FIRST_YEAR
                        || (int)$year > self::LAST_YEAR
                    )
                ) {
                    continue;
                }
                $yearFirst =
                    $order === DateFormat::YEAR_MONTH_DAY_SEPARATED
                    || $order === DateFormat::YEAR_DAY_MONTH_SEPARATED;
                if (!$yearFirst && strlen(string: $first) > 2) {
                    continue;
                }
                if ($yearFirst && strlen(string: $first) < 2) {
                    continue;
                }
                if ($yearFirst && strlen(string: $last) > 2) {
                    continue;
                }
                if (!self::isDayOfMonth(month: (int)$month, day: (int)$day)) {
                    continue;
                }
                // Not measured: days, years, four orders, four widths, four separators.
                $bits = log(
                    num: 366
                        * (strlen(string: $year) === 4 ? self::YEARS : 100)
                        * 4
                        * 4
                        * 4,
                    base: 2,
                );
                $fullYear = (int)$year;
                if (strlen(string: $year) === 2) {
                    $fullYear += $fullYear < 50 ? 2000 : 1900;
                }
                $padding = match (true) {
                    strlen(string: $month) === 2
                        && strlen(string: $day) === 2
                        => 'pad',
                    strlen(string: $month) === 1
                        && strlen(string: $day) === 1
                        => 'nopad',
                    default => null,
                };
                $format = $order->value . $separator . strlen(string: $year);
                $prices = $files->patternPrices;
                if ($padding !== null) {
                    $measured = $prices->bits(
                        key: PatternPriceFile::DATE_CLASS
                            . $format
                            . $padding
                            . '|'
                            . $fullYear,
                    );
                } else {
                    // Day and month written differently (1/05): not measured, the dearer of the two forms that were, and a bit.
                    $padded = $prices->bits(
                        key: PatternPriceFile::DATE_CLASS
                            . $format
                            . 'pad|'
                            . $fullYear,
                    );
                    $unpadded = $prices->bits(
                        key: PatternPriceFile::DATE_CLASS
                            . $format
                            . 'nopad|'
                            . $fullYear,
                    );
                    $measured =
                        $padded === null && $unpadded === null
                            ? null
                            : max($padded ?? $unpadded, $unpadded ?? $padded) + 1.0;
                }
                $named = $prices->bits(
                    key: PatternPriceFile::NAMED_DATE . $dateText,
                );
                if ($named !== null) {
                    $measured = $named;
                }
                if ($measured !== null) {
                    $bits = $measured;
                }
                if ($best === null || $bits < $best[1]) {
                    $best = [$order, $bits];
                }
            }
            if ($best !== null) {
                $pieces[$offset + strlen(string: $dateText)][] = new CandidatePiece(
                    begin: $offset,
                    end: $offset + strlen(string: $dateText),
                    kind: PieceKind::DATE,
                    text: $dateText,
                    bits: $best[1],
                    dateFormat: $best[0],
                );
            }
        }
    }

    /**
     * The formats `$length` digits may be read in.
     *
     * @return list<array{DateFormat, int, int, int, int}>
     */
    private static function digitDateFormats(int $length): array
    {
        return self::DIGIT_DATE_FORMATS[$length] ?? [];
    }

    /**
     * A month and a year with a separator between ("06/1982", "06-82"),
     * priced by the measured median of their format and year, or by the
     * months, years, widths and separators when that was not measured.
     *
     * @param array<int, list<CandidatePiece>> $pieces
     */
    private static function monthsAndYears(
        OpenDataFiles $files,
        #[SensitiveParameter] string $text,
        #[SensitiveParameter] array &$pieces,
    ): void {
        $found = preg_match_all(
            pattern: '~(?<!\d)(?=((\d{1,2})([/\-._])(\d{4}|\d{2}))(?!\d))~',
            subject: $text,
            matches: $matches,
            flags: PREG_OFFSET_CAPTURE | PREG_SET_ORDER,
        );
        if (!$found) {
            return;
        }
        foreach ($matches as $match) {
            [$dateText, $offset] = $match[1];
            $month = $match[2][0];
            $year = $match[4][0];
            if ((int)$month < 1 || (int)$month > 12) {
                continue;
            }
            $fullYear = (int)$year;
            if (strlen(string: $year) === 2) {
                $fullYear += $fullYear < 50 ? 2000 : 1900;
            } elseif (
                $fullYear < self::FIRST_YEAR
                || $fullYear
                    > self::LAST_YEAR
            ) {
                continue;
            }
            $format =
                DateFormat::MONTH_YEAR_SEPARATED->value
                . $match[3][0]
                . strlen(string: $year)
                . (strlen(string: $month) === 2 ? 'pad' : 'nopad');
            $bits = $files->patternPrices->bits(
                key: PatternPriceFile::DATE_CLASS . $format . '|' . $fullYear,
            ) ?? log(
                num: 12
                    * (strlen(string: $year) === 4 ? self::YEARS : 100)
                    * 2
                    * 4,
                base: 2,
            );
            $pieces[$offset + strlen(string: $dateText)][] = new CandidatePiece(
                begin: $offset,
                end: $offset + strlen(string: $dateText),
                kind: PieceKind::DATE,
                text: $dateText,
                bits: $bits,
                dateFormat: DateFormat::MONTH_YEAR_SEPARATED,
            );
        }
    }

    /**
     * Digits that read as a date, as [format, bits], or null. A common
     * date costs its own measured price; another, the measured price of
     * its format and year; the cheapest reading wins.
     *
     * @return ?array{DateFormat, float}
     */
    private static function dateOfDigits(
        OpenDataFiles $files,
        #[SensitiveParameter] string $digits,
    ): ?array {
        $length = strlen(string: $digits);
        $formats = self::digitDateFormats(length: $length);
        $best = null;
        foreach ($formats as [$format, $month, $day, $year, $yearDigits]) {
            $monthValue = (int)substr(
                string: $digits,
                offset: $month,
                length: 2,
            );
            $isDate = $day === -1
                ? $monthValue >= 1 && $monthValue <= 12
                : self::isDayOfMonth(
                    month: $monthValue,
                    day: (int)substr(string: $digits, offset: $day, length: 2),
                );
            if (!$isDate) {
                continue;
            }
            $fullYear = $year === -1
                ? 0
                : (int)substr(
                    string: $digits,
                    offset: $year,
                    length: $yearDigits,
                );
            if ($yearDigits === 2) {
                $fullYear += $fullYear < 50 ? 2000 : 1900;
            }
            if (
                $yearDigits === 4
                && (
                    $fullYear < self::FIRST_YEAR
                    || $fullYear > self::LAST_YEAR
                )
            ) {
                continue;
            }
            $bits =
                $files->patternPrices->bits(
                    key: PatternPriceFile::NAMED_DATE . $digits,
                )
                    ?? $files->patternPrices->bits(
                        key: PatternPriceFile::DATE_CLASS
                            . $format->value
                            . '|'
                            . $fullYear,
                    )
                    ?? log(
                        num: ($day === -1 ? 12 : 366)
                            * match ($yearDigits) {
                                0 => 1,
                                2 => 100,
                                default => self::YEARS,
                            }
                            * count(value: $formats),
                        base: 2,
                    );
            if ($best === null || $bits < $best[1]) {
                $best = [$format, $bits];
            }
        }
        return $best;
    }

    private static function isDayOfMonth(int $month, int $day): bool
    {
        if ($month < 1 || $month > 12 || $day < 1) {
            return false;
        }
        return (
            $day
                <= [31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][$month
                    - 1]
        );
    }

    /**
     * Detects walks of 3 to 32 neighboring keys on a QWERTY keyboard, priced by
     * their measured rank as whole passwords.
     *
     * @param list<string> $characters
     * @param array<int, list<CandidatePiece>> $pieces
     */
    public static function keyboardWalks(
        OpenDataFiles $files,
        #[SensitiveParameter] array $characters,
        #[SensitiveParameter] array &$pieces,
    ): void {
        $keys = KeyboardLayout::keys();
        $length = count(value: $characters);
        for ($begin = 0; $begin + 2 < $length; $begin++) {
            if (!isset($keys[$characters[$begin]])) {
                continue;
            }
            $direction = -1;
            $turns = 0;
            $shifted = $keys[$characters[$begin]][2] ? 1 : 0;
            for ($at = $begin + 1; $at < min($length, $begin + self::LONGEST_WALK); $at++) {
                $to = $keys[$characters[$at]] ?? null;
                if ($to === null) {
                    break;
                }
                $step = KeyboardLayout::direction(
                    from: $keys[$characters[$at - 1]],
                    to: $to,
                );
                if ($step < 0) {
                    break;
                }
                if ($direction >= 0 && $step !== $direction) {
                    $turns++;
                }
                $direction = $step;
                $shifted += $to[2] ? 1 : 0;
                $keysWalked = $at - $begin + 1;
                if ($keysWalked < 3) {
                    continue;
                }
                $text = implode(
                    separator: '',
                    array: array_slice(
                        array: $characters,
                        offset: $begin,
                        length: $keysWalked,
                    ),
                );
                $pieces[$at + 1][] = new CandidatePiece(
                    begin: $begin,
                    end: $at + 1,
                    kind: PieceKind::KEYBOARD_WALK,
                    text: $text,
                    bits: self::walkBits(
                        files: $files,
                        text: $text,
                        keys: $keysWalked,
                        turns: $turns,
                        shifted: $shifted,
                    ),
                    keyboardTurns: $turns,
                );
            }
        }
    }

    /**
     * The code length of a walk where nothing was measured: where it
     * starts, its first direction, how long it is, whether it turns, and
     * where and which way it turns.
     */
    private static function walkModelBits(int $keys, int $turns): float
    {
        $bits =
            log(num: KeyboardLayout::KEYS, base: 2)
            + log(
                num: self::DIRECTIONS,
                base: 2,
            )
            + log(num: $keys - 2, base: 2)
            + 1.0;
        if ($turns > 0) {
            $bits +=
                log(num: $keys - 2, base: 2)
                + BitArithmetic::log2Choose(
                    from: $keys - 2,
                    chosen: $turns,
                )
                + ($turns * log(num: 5, base: 2));
        }
        return $bits;
    }

    /**
     * A walk's price: the commonest 2,048 walks by their own measured
     * rank, the rest by the measured rank of their class (length, turns,
     * shifted). A walk longer than 12 keys or with more than two turns
     * costs its class at 12 keys or two turns and the model's extra bits;
     * a walk with only some keys shifted costs which keys, 1 + keys bits.
     */
    private static function walkBits(
        OpenDataFiles $files,
        #[SensitiveParameter] string $text,
        int $keys,
        int $turns,
        int $shifted,
    ): float {
        $named = $files->patternPrices->bits(
            key: PatternPriceFile::NAMED_WALK . $text,
        );
        if ($named !== null) {
            return $named;
        }
        $measuredKeys = min($keys, self::LONGEST_MEASURED_WALK);
        $measuredTurns = min($turns, self::MOST_MEASURED_TURNS);
        $allShifted = $shifted === $keys ? 1 : 0;
        $class = $files->patternPrices->bits(
            key: PatternPriceFile::WALK_CLASS
                . "{$measuredKeys}/{$measuredTurns}/{$allShifted}",
        );
        if ($class === null) {
            $shiftBits = match (true) {
                $shifted === 0 => 0.0,
                $shifted === $keys => 1.0,
                default => 1.0 + $keys,
            };
            return self::walkModelBits(keys: $keys, turns: $turns) + $shiftBits;
        }
        $class +=
            self::walkModelBits(keys: $keys, turns: $turns)
            - self::walkModelBits(keys: $measuredKeys, turns: $measuredTurns);
        return $class + ($shifted > 0 && $shifted < $keys ? 1.0 + $keys : 0.0);
    }

    /**
     * Numbers written one after another, each one more or one less than the
     * last ("123456789101112", "100101102", "987654321"): at least three
     * numbers and six digits. A count is priced by its first number (one of
     * 10^d for d digits), its direction, how many numbers it has, and one
     * bit for its kind, so a long count is cheap however long it runs.
     *
     * @param list<string> $characters
     * @param array<int, list<CandidatePiece>> $pieces
     */
    public static function counting(#[SensitiveParameter] array $characters, #[SensitiveParameter] array &$pieces): void
    {
        $length = count(value: $characters);
        $digits = '';
        foreach ($characters as $character) {
            $digits .= strlen(string: $character) === 1
            && ctype_digit(
                text: $character,
            )
                ? $character
                : ' ';
        }
        for ($begin = 0; $begin + 6 <= $length; $begin++) {
            if ($digits[$begin] === ' ') {
                continue;
            }
            for ($firstDigits = 1; $firstDigits <= 4 && $begin + $firstDigits <= $length; $firstDigits++) {
                $first = substr(
                    string: $digits,
                    offset: $begin,
                    length: $firstDigits,
                );
                if (
                    !ctype_digit(text: $first)
                    || (
                        $firstDigits > 1
                        && $first[0] === '0'
                    )
                ) {
                    break;
                }
                foreach ([1, -1] as $step) {
                    $current = (int)$first;
                    $at = $begin + $firstDigits;
                    $numbers = 1;
                    while (true) {
                        $next = $current + $step;
                        if ($next < 0) {
                            break;
                        }
                        $written = (string)$next;
                        if (
                            substr(
                                string: $digits,
                                offset: $at,
                                length: strlen(
                                    string: $written,
                                ),
                            ) !== $written
                        ) {
                            break;
                        }
                        $at += strlen(string: $written);
                        $current = $next;
                        $numbers++;
                        if ($numbers >= 3 && $at - $begin >= 6) {
                            $pieces[$at][] = new CandidatePiece(
                                begin: $begin,
                                end: $at,
                                kind: PieceKind::COUNTING,
                                text: substr(
                                    string: $digits,
                                    offset: $begin,
                                    length: $at - $begin,
                                ),
                                bits: ($firstDigits * log(num: 10, base: 2))
                                    + 1.0
                                    + log(num: $numbers, base: 2)
                                    + 1.0,
                                sequenceStep: $step,
                            );
                        }
                    }
                }
            }
        }
    }

    /**
     * Runs of letters or digits a constant step of 1 to 4 apart, priced by
     * their measured rank as whole passwords, or by a code of where they
     * start, their step and their length.
     *
     * @param list<string> $characters
     * @param array<int, list<CandidatePiece>> $pieces
     */
    public static function sequences(
        OpenDataFiles $files,
        #[SensitiveParameter] array $characters,
        #[SensitiveParameter] array &$pieces,
    ): void {
        $length = count(value: $characters);
        for ($begin = 0; $begin + 2 < $length; $begin++) {
            $class = CharacterClass::of(character: $characters[$begin]);
            $isLetterOrDigit =
                $class === CharacterClass::LOWER_CASE
                || $class === CharacterClass::CAPITAL
                || $class === CharacterClass::DIGIT;
            if (!$isLetterOrDigit) {
                continue;
            }
            if (
                CharacterClass::of(character: $characters[$begin + 1])
                !== $class
            ) {
                continue;
            }
            $step =
                ord(character: $characters[$begin + 1])
                - ord(
                    character: $characters[$begin],
                );
            if ($step === 0 || abs(num: $step) > 4) {
                continue;
            }
            for ($at = $begin + 2; $at < $length; $at++) {
                $continues =
                    CharacterClass::of(character: $characters[$at])
                        === $class
                    && ord(character: $characters[$at])
                        - ord(
                            character: $characters[$at - 1],
                        )
                        === $step;
                if (!$continues) {
                    break;
                }
                $runLength = $at - $begin + 1;
                $stepBits = match ($step) {
                    1 => 1.0,
                    -1 => 2.0,
                    default => 2.0 + log(num: 6, base: 2),
                };
                $text = implode(
                    separator: '',
                    array: array_slice(
                        array: $characters,
                        offset: $begin,
                        length: $runLength,
                    ),
                );
                $bits =
                    $files->patternPrices->bits(
                        key: PatternPriceFile::NAMED_RUN . $text,
                    )
                    ?? log(num: CharacterClass::size(class: $class), base: 2)
                        + $stepBits
                        + log(num: $runLength - 2, base: 2)
                        + 1.0;
                $pieces[$at + 1][] = new CandidatePiece(
                    begin: $begin,
                    end: $at + 1,
                    kind: PieceKind::SEQUENCE,
                    text: $text,
                    bits: $bits,
                    sequenceStep: $step,
                );
            }
        }
    }
}
