<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy\_dto;

/**
 * Where a leaked password ranks: the class of ranks it falls in (no class
 * is wider than a tenth of its first rank), and how often the passwords
 * of that class were seen.
 */
final readonly class KnownPasswordRank
{
    /**
     * @param int $firstRank The class's first rank, 1 the most seen password.
     * @param int $lastRank The class's last rank.
     * @param int $guesses The class's middle rank: about how many guesses an attacker who tries the list in order needs.
     * @param int $fewestTimesSeen How often the least seen password of the class was seen.
     * @param int $mostTimesSeen How often the most seen password of the class was seen.
     */
    public function __construct(
        public int $firstRank,
        public int $lastRank,
        public int $guesses,
        public int $fewestTimesSeen,
        public int $mostTimesSeen,
    ) {}
}
