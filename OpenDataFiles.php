<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy;

/**
 * Holds the data files opened for a single measurement. Large files are read
 * in place and small files are loaded whole; closing releases all state so
 * workers retain nothing between passwords.
 *
 * @internal
 */
final readonly class OpenDataFiles
{
    private function __construct(
        public WordAndNameTrie $words,
        public KnownPasswordFile $knownPasswords,
        public KnownPasswordFile $wordPairs,
        public PatternPriceFile $patternPrices,
        public HabitPrices $habitPrices,
        public LetterPairs $letterPairs,
        public bool $knownPasswordFileIsLarger,
    ) {}

    /** Opens all required data files, using `$knownPasswordFile` for leaked-password lookups. */
    public static function open(string $knownPasswordFile): self
    {
        return new self(
            words: WordAndNameTrie::open(),
            knownPasswords: KnownPasswordFile::open(path: $knownPasswordFile),
            wordPairs: WordPairFile::open(),
            patternPrices: PatternPriceFile::open(),
            habitPrices: HabitPrices::read(),
            letterPairs: LetterPairs::read(),
            knownPasswordFileIsLarger: $knownPasswordFile
                !== KnownPasswordFile::FILE,
        );
    }

    public function close(): void
    {
        $this->words->close();
        $this->knownPasswords->close();
        $this->wordPairs->close();
        $this->patternPrices->close();
    }
}
