<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy\_dto;

/**
 * Rank bucket for a leaked password (each bucket spans at most one-tenth of
 * its starting rank) along with its observed frequency range.
 */
final readonly class KnownPasswordRank
{
    /**
     * @param int $firstRank Starting rank of this bucket (1 = most common password).
     * @param int $lastRank Ending rank of this bucket.
     * @param int $guesses Midpoint rank estimating guesses needed when trying the list in order.
     * @param int $fewestTimesSeen Minimum observed count in this bucket.
     * @param int $mostTimesSeen Maximum observed count in this bucket.
     */
    public function __construct(
        public int $firstRank,
        public int $lastRank,
        public int $guesses,
        public int $fewestTimesSeen,
        public int $mostTimesSeen,
    ) {}
}
