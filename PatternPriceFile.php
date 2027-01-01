<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy;

use SensitiveParameter;
use function array_key_exists;
use function hash;
use function ord;
use function strcmp;
use function substr;

/**
 * The measured prices of the patterns people use, read in place: keyboard
 * walks, runs, dates, slips, endings chained after a number, separators
 * between the words of a phrase, a word typed twice, how a phrase is
 * capitalized, spellings put before or after words, accented and
 * full-width letters, and a word's price by its length. Each was measured
 * as words were: by how far down the list of leaked passwords the
 * patterns of a kind sit. The commonest
 * walks, runs and dates are priced by name; every other walk by its class
 * (length, turns, whether shifted), every other date by its format and
 * year; a slip by its kind and where in the word it falls; a symbol (or
 * up to four) after a number at the end, or one between a word and such a
 * number, by the symbols and whether the number is a year.
 * The file, format "ZEKR" version 2, all integers big-endian: "ZEKR",
 * version u16, bucket bits u8 (12), key bytes u8 (6), entries u32, the
 * date of the measurement (yyyymmdd) u32; then 2^bucket-bits + 1 u32
 * record numbers (bucket b holds the records from the b-th to the next);
 * then the records, sorted within each bucket, each the xxh3 of the
 * entry's key after its first two bytes, which pick the bucket, and the
 * price in hundredths of a bit, a signed 16-bit integer; then the checksum
 * (DataFile). A key is one of the prefixes below and the pattern's text or
 * class. scripts/zanentropy-data.php builds the file.
 *
 * @internal
 */
final class PatternPriceFile
{
    public const string FILE = __DIR__ . '/data/pattern-prices.bin';
    public const int VERSION = 2;
    public const int BUCKET_BITS = 12;
    public const int KEY_BYTES = 6;
    public const int HEADER_BYTES = 16;
    private const int RECORD_BYTES = self::KEY_BYTES + 2;

    /** A keyboard walk by its text, such as `qwerty`. */
    public const string NAMED_WALK = "walk\x1f";
    /** A class of walks: `length/turns/shifted`, such as `6/0/0`. */
    public const string WALK_CLASS = "walk-class\x1f";
    /** A run by its text, such as `abcd` or `2468`. */
    public const string NAMED_RUN = "run\x1f";
    /** A date by its text, such as `11231982` or `11/23/1982`. */
    public const string NAMED_DATE = "date\x1f";
    /** A class of dates: `format|year`, such as `mmddyyyy|1982` or `mdy/4pad|1982`; a format without a year has year 0. */
    public const string DATE_CLASS = "date-class\x1f";
    /** A slip: `kind:place`, such as `del:end`. */
    public const string SLIP = "slip\x1f";
    /** Symbols after a number at the end, one to four: `year|!`, `other|!` or `year|!@#`, what they add to the word and number before them ("Summer2023!", "Temp2024!@#"); `separated-year|!` after a year a separator joins to the word ("Machines@2019!"). */
    public const string SYMBOL_AFTER_NUMBER = "symbol-after-number\x1f";
    /** A symbol between a word and a number at the end: `year|@` or `other|@`, what it adds to the word and number ("Gabriel@2023"). */
    public const string SEPARATOR_BEFORE_NUMBER = "separator-before-number\x1f";
    /** One separator between the words of a phrase, such as a space: what it adds to the phrase written without. */
    public const string PHRASE_SEPARATOR = "phrase-separator\x1f";
    /** A word typed twice with nothing between (`none`) or with any symbol between (`any-symbol`), what that adds to the word ("messimessi", "lana~lana"): one price for every symbol. */
    public const string WORD_TWICE = "word-twice\x1f";
    /** A symbol that is not a look-alike in place of one letter of a word ("p😀ssword"): what that adds to the word. */
    public const string SYMBOL_FOR_LETTER = 'symbol-for-letter';
    /** How a sequence of words is capitalized: `each-word` ("PoliceSchool"), `first-word` ("Policeschool"), or `all-letters` (cost relative to lowercase). */
    public const string SEQUENCE_CAPITALS = "sequence-capitals\x1f";
    /** A spelling or phrase people put before words, such as `4ever`, `luv` or `ilove`: what it adds to the word after it; `*phrase` for any other listed phrase. */
    public const string WORD_LEAD = "word-lead\x1f";
    /** A spelling or phrase people put after words, such as `luv`, `4life` or `ismylove`: what it adds to the word before it; `*phrase` for any other listed phrase. */
    public const string WORD_FOLLOW = "word-follow\x1f";
    /** A word of a script other than the Latin, by its letters (`1` to `24`): what the measured English words of that length cost, at their median. */
    public const string WORD_OF_LETTERS = "word-of-letters\x1f";
    /** Letters written with accents (`pässword`): what that adds to the word. */
    public const string ACCENTED_LETTERS = 'accented-letters';
    /** Letters written full-width (`ｐａｓｓｗｏｒｄ`): what that adds to the word. */
    public const string FULL_WIDTH_LETTERS = 'full-width-letters';

    /** @var array<string, ?float> Each key looked up in the measuring under way, with its price or null. */
    private array $looked = [];

    private int $entries;

    private function __construct(private DataFile $file, string $header)
    {
        $this->entries = DataFile::unsigned32(bytes: $header, at: 8);
        $fits =
            ord(character: $header[6]) === self::BUCKET_BITS
            && ord(character: $header[7]) === self::KEY_BYTES
            && self::HEADER_BYTES
            + (4 * ((1 << self::BUCKET_BITS) + 1))
            + ($this->entries * self::RECORD_BYTES) === $file->bodyEnd();
        if (!$fits) {
            $file->close();
            throw new DataFileException(
                message: "ZanEntropy's pattern prices {$file->path} have a header that does not fit them",
            );
        }
    }

    /** The file, open for one measuring. */
    public static function open(): self
    {
        [$file, $header] = DataFile::open(
            path: self::FILE,
            name: 'ZEKR',
            version: self::VERSION,
            headerBytes: self::HEADER_BYTES,
        );
        return new self(file: $file, header: $header);
    }

    /** Closes the file and lets go of what was read. */
    public function close(): void
    {
        $this->file->close();
        $this->looked = [];
    }

    /** Whether the file's checksum matches its bytes. */
    public function checksumMatches(): bool
    {
        return $this->file->checksumMatches();
    }

    /** The price in bits of `$key` (a prefix above and its text), or null when nothing was measured for it. */
    public function bits(#[SensitiveParameter] string $key): ?float
    {
        if (array_key_exists(key: $key, array: $this->looked)) {
            return $this->looked[$key];
        }
        $hash = hash(algo: 'xxh3', data: $key, binary: true);
        $bucket =
            ((ord(character: $hash[0]) << 8) | ord(character: $hash[1]))
            >> (16 - self::BUCKET_BITS);
        $wanted = substr(string: $hash, offset: 2, length: self::KEY_BYTES);
        $bounds = $this->file->read(
            offset: self::HEADER_BYTES + (4 * $bucket),
            length: 8,
        );
        $first = DataFile::unsigned32(bytes: $bounds, at: 0);
        $after = DataFile::unsigned32(bytes: $bounds, at: 4);
        if ($after > $this->entries || $first > $after) {
            throw new DataFileException(
                message: "ZanEntropy's pattern prices {$this->file->path} have a bucket outside their records",
            );
        }
        $found = null;
        if ($after > $first) {
            $indexBytes = 4 * ((1 << self::BUCKET_BITS) + 1);
            $records = $this->file->read(
                offset: self::HEADER_BYTES
                    + $indexBytes
                    + (
                        $first
                        * self::RECORD_BYTES
                    ),
                length: ($after - $first) * self::RECORD_BYTES,
            );
            $low = 0;
            $high = $after - $first - 1;
            while ($low <= $high) {
                $middle = ($low + $high) >> 1;
                $order = strcmp(
                    string1: substr(
                        string: $records,
                        offset: $middle * self::RECORD_BYTES,
                        length: self::KEY_BYTES,
                    ),
                    string2: $wanted,
                );
                if ($order === 0) {
                    $hundredths = DataFile::unsigned16(
                        bytes: $records,
                        at: ($middle * self::RECORD_BYTES) + self::KEY_BYTES,
                    );
                    $found =
                        (
                            $hundredths >= 0x8000
                                ? $hundredths - 0x10000
                                : $hundredths
                        ) / 100;
                    break;
                }
                if ($order < 0) {
                    $low = $middle + 1;
                } else {
                    $high = $middle - 1;
                }
            }
        }
        return $this->looked[$key] = $found;
    }
}
