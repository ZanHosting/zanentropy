<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy\_dto;

/**
 * Identifies which leaked-password list a measurement searched. The package
 * ships the top one million passwords; a larger file catches far more
 * real-world passwords (without it, many weak ones score too high), so
 * callers should display which list is active.
 */
final readonly class KnownPasswordSource
{
    /**
     * @param bool $isLargerFile True if the caller's larger file was used; false when the bundled top million was used (by choice or because the larger file was unavailable).
     * @param int $passwords Total number of leaked passwords in the file.
     * @param int $fewestTimesSeen Minimum observation count included in the list.
     */
    public function __construct(
        public bool $isLargerFile,
        public int $passwords,
        public int $fewestTimesSeen,
    ) {}
}
