<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy;

/**
 * The data files one measuring reads, open for that measuring alone: the
 * large ones are read in place and the small ones whole, and closing them
 * lets go of everything read, so a worker keeps nothing between strings.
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

    /** Every file, with the known passwords from `$knownPasswordFile`. */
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
