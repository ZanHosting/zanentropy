<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy;

/**
 * The leaked passwords that are two words of the sequence vocabulary
 * joined ("ilove", "mywife", "robertocarlos"), with their ranks in the
 * whole list of 2.07 billion, in the known-password format: every pair of
 * the 3,000 commonest words and names that people really use, about a
 * million of the nine million there are. It tells the measure how common
 * a pair of words is down to the end of the list, beyond the top million,
 * so that two common words are priced as the pair they are rather than as
 * two words chosen apart. scripts/zanentropy-data.php builds it from the
 * full list.
 */
final class WordPairFile
{
    public const string FILE = __DIR__ . '/data/en-word-pairs.bin';

    /** The file, open for one measuring. */
    public static function open(): KnownPasswordFile
    {
        return KnownPasswordFile::open(path: self::FILE);
    }
}
