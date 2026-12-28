<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy;

/**
 * Known-password file of leaked two-word concatenations from the sequence
 * vocabulary (such as "ilove", "mywife", "robertocarlos") with ranks from the
 * full 2.07-billion-entry list: roughly one million observed pairs out of nine
 * million possible pairs among the 3,000 commonest words and names. Lets the
 * estimator price common pairs beyond the top million as pairs rather than two
 * independent words. Built by `scripts/zanentropy-data.php`.
 *
 * @internal
 */
final class WordPairFile
{
    public const string FILE = __DIR__ . '/data/en-word-pairs.bin';

    /** Opens the word-pair file for a single measurement. */
    public static function open(): KnownPasswordFile
    {
        return KnownPasswordFile::open(path: self::FILE);
    }
}
