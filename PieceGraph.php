<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy;

use ZanHosting\ZanEntropy\_dto\CandidatePiece;

/**
 * The pieces found in one string, as the path search reads them: each
 * piece by where it ends and by where it begins, and the runs of
 * characters longer than a short run only as numbers (their bits and
 * split term by where they begin and end), since a string of 128
 * characters has over 6,000 of them and the path takes few. Held for one
 * string and let go with it.
 */
final readonly class PieceGraph
{
    /**
     * @param list<string> $characters
     * @param array<int, list<CandidatePiece>> $byEnd
     * @param array<int, list<CandidatePiece>> $byBegin
     * @param array<int, array<int, float>> $runBits The bits of each longer run, by where it begins and then where it ends.
     * @param array<int, array<int, float>> $runSplits The split term of each longer run, the same way.
     * @param array<int, array<int, true>> $runWordLike The longer runs of letters only, which read as a word (CandidatePiece::isWordLike).
     * @param list<string> $remembered The separators the search remembers, the empty one first.
     */
    public function __construct(
        public array $characters,
        public array $byEnd,
        public array $byBegin,
        public array $runBits,
        public array $runSplits,
        public array $runWordLike,
        public array $remembered,
    ) {}
}
