<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy;

use SensitiveParameter;
use ZanHosting\ZanEntropy\_dto\CandidatePiece;

/**
 * Candidate pieces indexed for the shortest-path search: pieces grouped by end
 * and start position, plus longer character runs stored only as numeric costs
 * (bit cost and split term indexed by start/end) because a 128-character string
 * has over 6,000 such runs and the optimal path uses few of them. Released
 * once the string finishes measuring.
 *
 * @internal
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
        #[SensitiveParameter] public array $characters,
        #[SensitiveParameter] public array $byEnd,
        #[SensitiveParameter] public array $byBegin,
        public array $runBits,
        public array $runSplits,
        public array $runWordLike,
        #[SensitiveParameter] public array $remembered,
    ) {}
}
